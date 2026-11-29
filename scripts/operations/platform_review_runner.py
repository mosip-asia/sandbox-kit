#!/usr/bin/env python3
"""Build the platform stage review on a runner, bound to the live cluster, sealed in the chain's encrypted evidence.

Inputs come from stores: the generation's retained credentials, the hosts stage's retained cluster handoff
(kubeconfig and the support host's database password), the locked charts from the artifact cache, and the machine
inputs of the capacity review. The review is rebound to the live cluster over the VPN exactly as the existing
cluster handoff does. The bundle holds credentials, so it is retained only as one archive under SSE-KMS. The chain
gate validates a platform `plan` first. Recording the attempt `planned` is the plan job's work, after its Terraform
plan exists. Only digests are printed.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache
import chain_authorization_dispatch as dispatch
import chain_gate
import chain_secret_store
import chain_stage_output
import chain_state_store
import hosts_review_runner
import kit_environments as ke

HOSTS_ID, CAPACITY_ID = 1000, 2000   # the handoff recipe names runs by number; these name retained attempts instead


class PlatformReviewFailure(Exception):
    """Carries only a fixed phase label."""


def compile_inputs(environment, size, cache, credentials, lock):
    """The platform and external inputs and their locked charts, from a chart directory and given credentials."""
    from build_external_bootstrap import CAPTCHA_KEYS
    from kit_environments import environment as declared, kit_configuration
    from profile_external_inputs import compile_profile_external, external_releases
    from profile_platform_inputs import compile_profile_platform
    from profile_render import chart_row
    from profile_selection import for_environment
    import selection_template as st
    cache = Path(cache)
    config = kit_configuration(environment)
    platform = compile_profile_platform(config, cache, lock, size)
    credentials = json.loads(json.dumps(credentials))
    # CAPTCHA is off for selection environments; the Secret needs the keys to exist, so they are written explicitly empty.
    credentials['bootstrap'].setdefault('s3_pretext_value', '')   # the non-secret S3 pretext; empty, as for every selection environment
    credentials['bootstrap']['captcha'] = {key: '' for key in CAPTCHA_KEYS}
    external = compile_profile_external(config, credentials, platform['global'], cache, lock, size=size)
    grab = lambda layer, release: (cache / chart_row(lock, layer, release)['cache_filename']).read_bytes()
    charts = {'platform': {'istio-operator': (cache / (st.ISTIO_OPERATOR_SHA + '.tgz')).read_bytes(),
                           'rancher-monitoring-crd': grab('prereq', 'rancher-monitoring-crd')},
              'external': {c['name']: grab('external', c['name'])
                           for c in external_releases(for_environment(declared(environment)))}}
    return platform, external, charts, credentials['postgres_root_password']


def build(environment, chain_id, hosts_attempt, capacity_attempt, bundle_sha256, *, actions, now=None, config=None,
          store=None, state_factory=None, ownership=None, secret_factory=None, tfvars_reader=None, compile_fn=None,
          kubectl_fn=None, handoff_fn=None, workdir=None, retainer=None, bundle_credentials=None, lock=None):
    phase = 'gate'
    try:
        now = now or dt.datetime.now(dt.timezone.utc)
        config = config or ke.load()
        store = store or dispatch.authorization_store(environment, config)
        gate = chain_gate.authorize(environment, chain_id, 'platform', 'plan', actions=actions, now=now, config=config,
                                    store=store, state_factory=state_factory, ownership=ownership)
        attempt = gate['attempt']
        phase = 'inputs'
        verifier = {'storage_protection_verifier': store.storage_protection_verifier}
        lock = lock or json.loads((KIT / 'upstream-lock.json').read_bytes())
        hosts = lambda name: chain_stage_output.read(environment, chain_id, 'hosts', 'deploy', hosts_attempt, name, store=store)
        capacity = lambda name: chain_stage_output.read(environment, chain_id, 'capacity', 'deploy', capacity_attempt, name, store=store)
        hosts('hosts/postgres.password')   # fail early if the handoff was not retained
        hosts('hosts/main.kubeconfig')
        tfvars = json.loads((tfvars_reader or hosts_review_runner.capacity_tfvars)(
            config['aws']['state_bucket'], environment, bundle_sha256))
        with tempfile.TemporaryDirectory(prefix='platform-review-', dir=workdir) as directory:
            os.chmod(directory, 0o700)
            cache = Path(directory) / 'charts'
            artifact_cache.materialize_charts(store.client, store.bucket, store.account_id, environment, lock, cache)
            args = {'Bucket': store.bucket, 'ExpectedBucketOwner': store.account_id}
            csi_sha = lock['foundation_test']['artifact_hashes']['csi.tgz']
            csi = artifact_cache._read(store.client, args, artifact_cache.object_key(environment, csi_sha))
            if hashlib.sha256(csi).hexdigest() != csi_sha:
                raise ValueError('The cached CSI chart differs from its locked digest')
            if bundle_credentials is None:
                import runner_credentials
                secrets_store = (secret_factory or chain_secret_store.ChainSecretStore)(
                    store.client, store.bucket, store.account_id, store.kms_key_arn, environment,
                    gate['deployment_generation'], **verifier)
                bundle_credentials = runner_credentials.generate_and_retain(secrets_store, lock, cache)[0]
            # The compiler wants a placeholder database password; the cluster handoff below replaces it everywhere with
            # the support host's real one, so the real value is never compiled into the review.
            credentials = dict(bundle_credentials['external_generated'], postgres_root_password=secrets.token_urlsafe(48))
            phase = 'review'
            size = config['environments'][environment]['size']
            platform, external, charts, admin_password = (compile_fn or compile_inputs)(environment, size, cache, credentials, lock)
            import reference_template as rt
            import review_preparation
            import selection_template as st
            kubectl_path, kubectl_sha, _ = (kubectl_fn or (lambda: rt.kubectl_tool([], download=True)))()
            review, files = st.platform_template(environment, tfvars['configuration'], platform, external, charts,
                                                 csi_sha, kubectl_sha, admin_password, actions['sha'], now)
            files = dict(files, **{'charts/csi.tgz': csi, 'tools/kubectl': Path(kubectl_path)})
            bundle = Path(directory) / 'bundle'
            rt.write_review(review, files, bundle)
            phase = 'handoff'

            def fetch_for(run_id):
                source = hosts if int(run_id) == HOSTS_ID + hosts_attempt else capacity
                def fetch(name, target):
                    Path(target).write_bytes(source(name))
                    Path(target).chmod(0o600)
                return fetch
            detail = '%dx%d' % (HOSTS_ID + hosts_attempt, CAPACITY_ID + capacity_attempt)
            review = (handoff_fn or review_preparation.cluster_handoff)(
                review, bundle, detail, fetch_for, review_preparation.live_cluster_uid)
            raw = (json.dumps(review, indent=2) + '\n').encode()
            (bundle / 'stage.json').write_bytes(raw)
            review_sha = hashlib.sha256(raw).hexdigest()
            sealed = hosts_review_runner.archive(bundle)
            phase = 'retain'
            out = Path(directory) / 'out'
            out.mkdir(mode=0o700)
            (out / 'bundle.tar').write_bytes(sealed)
            (out / 'stage.json').write_bytes(raw)
            (retainer or chain_stage_output.retain)(environment, chain_id, 'platform', 'plan', attempt, out,
                                                     ['bundle.tar', 'stage.json'], store=store)
        return {'chain_id': chain_id, 'stage': 'platform', 'attempt': attempt, 'review_sha256': review_sha,
                'bundle_sha256': hashlib.sha256(sealed).hexdigest(),
                'review_issued_at': now.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
    except chain_gate.GateRefused:
        raise PlatformReviewFailure('gate') from None
    except Exception as exc:
        # Demo infrastructure: show the exception type and a short message so a failure is diagnosable.
        failure = PlatformReviewFailure(phase)
        failure.detail = type(exc).__name__ + ': ' + str(exc)[:200].replace(chr(10), ' ')
        raise failure from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--hosts-attempt', type=int, required=True)
    parser.add_argument('--capacity-attempt', type=int, required=True)
    parser.add_argument('--bundle-sha256', required=True, help='the capacity review bundle the chain deployed from')
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'), 'sha': env.get('GITHUB_SHA'),
               'actor': env.get('GITHUB_ACTOR'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    try:
        result = build(args.environment, args.chain_id, args.hosts_attempt, args.capacity_attempt, args.bundle_sha256,
                       actions=actions)
    except PlatformReviewFailure as failure:
        parser.error('Platform review failed closed at ' + str(failure) + ' (' + getattr(failure, 'detail', '') + ')')
    print(json.dumps(result, sort_keys=True))
    output = env.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('review_sha256=%s\nbundle_sha256=%s\nreview_issued_at=%s\nattempt=%d\n' % (
                result['review_sha256'], result['bundle_sha256'], result['review_issued_at'], result['attempt']))


if __name__ == '__main__':
    main()

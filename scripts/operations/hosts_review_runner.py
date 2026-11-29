#!/usr/bin/env python3
"""Build the hosts stage review on a runner and retain it, sealed, in the chain's encrypted evidence.

Every input comes from a store: the SSH private key from the generation's secret store, the TLS pair from the
protected store, the host inventory from the capacity apply's retained output, the artifact digests from the lock
(the bytes are restored from the artifact cache by the bootstrap job, which verifies each digest). The review
bundle holds private keys, so it is retained only as one archive under SSE-KMS, never in the ordinary review
location. The chain gate validates a hosts `plan` first; the attempt is then recorded `planned`. Only digests are
printed.
"""
import argparse
import datetime as dt
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_gate
import chain_secret_store
import chain_stage_output
import chain_state_store
import artifact_cache
import kit_environments as ke
import kit_machines
import tls_store

PUBLIC_LABELS = ('api', 'prereg', 'pmp', 'admin', 'iam')  # MOSIP UI hosts and Main IAM (the selection profiles, whose renderer keeps iam on the internal gateway)
# The reference profile uses the list its manually orchestrated chain proved (`reference_chain_builders.PUBLIC_LABELS`): Main IAM is NOT a public host. A host in
# the public server_name block is proxied to the public Istio gateway, and Keycloak's route is on the internal one (chain 45112880177: token HTTP 404).
REFERENCE_PUBLIC_LABELS = ('api', 'prereg', 'pmp', 'admin')


class HostsReviewFailure(Exception):
    """Carries only a fixed phase label."""


def capacity_tfvars(bucket, environment, bundle_sha256):
    """The capacity review's machine inputs (they carry the VPC), read from the review bundle location."""
    with tempfile.TemporaryDirectory() as directory:
        target = Path(directory) / 'machines.tfvars.json'
        source = 's3://%s/environments/%s/reviews/stages/%s/machines.tfvars.json' % (bucket, environment, bundle_sha256)
        result = subprocess.run(['aws', 's3', 'cp', source, str(target), '--only-show-errors'], capture_output=True, timeout=900)
        if result.returncode:
            raise ValueError('Capacity inputs could not be read')
        return target.read_bytes()


def archive(directory):
    """One deterministic tar of the review bundle: sorted, no ownership, fixed times."""
    buffer = io.BytesIO()
    root = Path(directory)
    with tarfile.open(fileobj=buffer, mode='w') as tar:
        for path in sorted(p for p in root.rglob('*') if p.is_file()):
            info = tarfile.TarInfo(path.relative_to(root).as_posix())
            data = path.read_bytes()
            info.size, info.mode, info.mtime, info.uid, info.gid = len(data), 0o600, 0, 0, 0
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def reference_tls(store, environment):
    """Read the reference profile's main and observation TLS pairs from protected storage."""
    values = {}
    for cluster in ('main', 'observ'):
        certificate, key = tls_store.read_pair(store.client, store.bucket, store.account_id, environment, cluster)
        values['tls/%s.crt' % cluster] = certificate
        values['tls/%s.key' % cluster] = key
    return values


def build(environment, chain_id, capacity_attempt, bundle_sha256, *, actions, now=None, config=None, store=None,
          state_factory=None, ownership=None, secret_factory=None, tls_reader=None, inventory_reader=None,
          tfvars_reader=capacity_tfvars, workdir=None, prepare=None, retainer=None, artifact_checker=None,
          lock_reader=None):
    phase = 'gate'
    try:
        now = now or dt.datetime.now(dt.timezone.utc)
        config = config or ke.load()
        store = store or dispatch.authorization_store(environment, config)
        gate = chain_gate.authorize(environment, chain_id, 'hosts', 'plan', actions=actions, now=now, config=config,
                                    store=store, state_factory=state_factory, ownership=ownership)
        attempt = gate['attempt']
        phase = 'inputs'
        verifier = {'storage_protection_verifier': store.storage_protection_verifier}
        secrets = (secret_factory or chain_secret_store.ChainSecretStore)(
            store.client, store.bucket, store.account_id, store.kms_key_arn, environment, gate['deployment_generation'], **verifier)
        ssh_key = secrets.read('ssh-private-key')[0]
        inventory = (inventory_reader or (lambda: chain_stage_output.read(
            environment, chain_id, 'capacity', 'deploy', capacity_attempt, 'foundation-inventory.json', store=store)))()
        vpc_id = json.loads(tfvars_reader(config['aws']['state_bucket'], environment, bundle_sha256))['foundation']['vpc_id']
        lock = lock_reader() if lock_reader else json.loads((KIT / 'upstream-lock.json').read_bytes())
        phase = 'review'
        with tempfile.TemporaryDirectory(prefix='hosts-review-', dir=workdir) as directory:
            os.chmod(directory, 0o700)
            registered = ke.environment(environment, config)
            domain = registered['domain']
            public_hosts = [label + '.' + domain for label in PUBLIC_LABELS]
            if registered['profile'] == 'rdi-reference':
                public_hosts = [label + '.' + domain for label in REFERENCE_PUBLIC_LABELS]
                import reference_template as rt
                tls = (tls_reader or (lambda: reference_tls(store, environment)))()
                # The artifacts (over 1 GiB together) are bound by their locked digests and are not carried in the sealed bundle: the hosts
                # apply places each one from the cache and verifies its digest as it is consumed. Here, every one must be present in the cache.
                checker = artifact_checker or (lambda digest: store.client.head_object(
                    Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Key=artifact_cache.object_key(environment, digest)).get('ContentLength'))
                for name, digest in sorted(lock['foundation_test']['artifact_hashes'].items()):
                    try:
                        size = checker(digest)
                    except Exception as error:     # a store error can quote the bucket, key or an ARN: name only its class
                        raise ValueError('A locked host artifact could not be checked in the cache: %s (%s)' % (name, type(error).__name__)) from None
                    if not isinstance(size, int) or size <= 0:
                        raise ValueError('A locked host artifact is missing from the cache: ' + name)
                review, files = rt.hosts_review(environment, ssh_key, tls, vpc_id, public_hosts, domain, lock,
                                                [], actions['sha'], now, embed_artifacts=False)
            else:
                certificate, tls_key = (tls_reader or (lambda: tls_store.read_pair(
                    store.client, store.bucket, store.account_id, environment, 'main')))()
                import selection_template as st
                rows = [{'path': st.ARTIFACTS + name, 'sha256': sha, 'private': False}
                        for name, sha in sorted(lock['foundation_test']['artifact_hashes'].items())]
                review, files = st.hosts_template(environment, ssh_key, certificate, tls_key, vpc_id,
                                                  public_hosts, rows, actions['sha'], now)
            import review_preparation
            bundle = Path(directory) / 'bundle'
            import reference_template as rt
            rt.write_review(review, files, bundle)

            def fetch(name, target):
                if name != 'foundation-inventory.json':
                    raise ValueError('Unexpected host preparation input')
                Path(target).write_bytes(inventory)
                Path(target).chmod(0o600)
            review = (prepare or review_preparation.hosts_prepare)(review, bundle, fetch, now)
            raw = (json.dumps(review, indent=2) + '\n').encode()
            (bundle / 'stage.json').write_bytes(raw)
            review_sha = hashlib.sha256(raw).hexdigest()
            sealed = archive(bundle)
            phase = 'retain'
            out = Path(directory) / 'out'
            out.mkdir(mode=0o700)
            (out / 'bundle.tar').write_bytes(sealed)
            (out / 'stage.json').write_bytes(raw)
            (retainer or chain_stage_output.retain)(environment, chain_id, 'hosts', 'plan', attempt, out,
                                                     ['bundle.tar', 'stage.json'], store=store)
        phase = 'state_transition'
        chain = (state_factory or chain_state_store.ChainStateStore)(
            store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id, **verifier)
        state, etag, _ = chain.read()
        chain.transition(etag, chain_id=chain_id, deployment_generation=state['deployment_generation'],
                         revision=state['revision'], stage='hosts', attempt=attempt, status='planned')
        return {'chain_id': chain_id, 'stage': 'hosts', 'attempt': attempt, 'review_sha256': review_sha,
                'bundle_sha256': hashlib.sha256(sealed).hexdigest(),
                'review_issued_at': now.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
    except chain_gate.GateRefused:
        raise HostsReviewFailure('gate') from None
    except Exception as exc:
        # Demo infrastructure: show the exception type and a short message so a failure is diagnosable.
        failure = HostsReviewFailure(phase)
        failure.detail = type(exc).__name__ + ': ' + str(exc)[:200].replace(chr(10), ' ')
        if isinstance(exc, chain_stage_output.OutputFailure) and exc.detail:
            failure.detail += ' (' + exc.detail[:200] + ')'   # only this failure's detail, a sanitized label naming the file and the limit
        raise failure from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--capacity-attempt', type=int, required=True)
    parser.add_argument('--bundle-sha256', required=True, help='the capacity review bundle the chain deployed from')
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'), 'sha': env.get('GITHUB_SHA'),
               'actor': env.get('GITHUB_ACTOR'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    try:
        result = build(args.environment, args.chain_id, args.capacity_attempt, args.bundle_sha256, actions=actions)
    except HostsReviewFailure as failure:
        parser.error('Hosts review failed closed at ' + str(failure) + ' (' + getattr(failure, 'detail', '') + ')')
    print(json.dumps(result, sort_keys=True))
    output = env.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('review_sha256=%s\nbundle_sha256=%s\nreview_issued_at=%s\nattempt=%d\n' % (
                result['review_sha256'], result['bundle_sha256'], result['review_issued_at'], result['attempt']))


if __name__ == '__main__':
    main()

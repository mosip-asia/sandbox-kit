#!/usr/bin/env python3
"""Build and retain the selection MOSIP stage review from this chain's applied platform bundle."""
import argparse
import datetime as dt
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]

import chain_authorization_dispatch as dispatch
import chain_gate
import chain_secret_store
import chain_state_store
import chain_stage_output
import chain_restore
import hosts_review_runner
import kit_environments as ke


class MosipReviewFailure(Exception):
    """Carries only a fixed phase label."""


def _require_platform_apply(state, platform_attempt, inspection):
    attempts = state.get('stages', {}).get('platform', [])
    if (type(platform_attempt) is not int or platform_attempt < 1 or platform_attempt != len(attempts) or
            attempts[platform_attempt - 1][-1] not in ('applied', 'verified')):
        raise ValueError('The latest platform attempt has not been applied')
    if inspection.get('plan_comparison', {}).get('consistent') is not True:
        raise ValueError('The platform post-apply inspection is incomplete or inconsistent')


def _workload_contract(environment, inputs, charts, platform_root, lock, helm):
    """Derive expected MOSIP and external workloads from the platform bundle and locked charts."""
    import workload_contract as wc
    from kit_environments import environment as declared
    from profile_external_inputs import external_releases
    from profile_render import module_components
    from profile_selection import for_environment
    selection = for_environment(declared(environment))
    main = json.loads((Path(platform_root) / 'main.tfvars.json').read_bytes())
    external = main['selection']['external']
    releases = []
    for component in module_components(selection):
        name = component['name']
        path = Path(platform_root) / 'mosip-contract-charts' / (name + '.tgz')
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(charts[name])
        releases.append({'name': name, 'namespace': component['namespace'], 'chart': path, 'value': inputs[name]})
    for component in external_releases(selection):
        name = component['name']
        releases.append({'name': name, 'namespace': component['namespace'], 'plain_sets': True,
                         'chart': Path(platform_root) / 'charts' / Path(external['chart_paths'][name]).name,
                         'value': json.loads((Path(platform_root) / 'inputs/external' / (name + '.json')).read_bytes())})
    version = '%s-workloads-%s' % (environment, hashlib.sha256((KIT / 'upstream-lock.json').read_bytes()).hexdigest()[:16])
    return (json.dumps(wc.contract(version, releases, lock, helm), indent=2) + '\n').encode()


def build(environment, chain_id, platform_attempt, hosts_attempt, capacity_attempt, bundle_sha256, *, actions,
          masterdata_cache_key, masterdata_contract_sha256,
          now=None, config=None, store=None, state_factory=None, ownership=None, secret_factory=None,
          retainer=None, workdir=None, platform_restorer=None, credential_reader=None,
          contract_fn=None, handoff_fn=None, lock=None):
    phase = 'gate'
    try:
        now = now or dt.datetime.now(dt.timezone.utc)
        config = config or ke.load()
        store = store or dispatch.authorization_store(environment, config)
        gate = chain_gate.authorize(environment, chain_id, 'mosip', 'plan', actions=actions, now=now, config=config,
                                    store=store, state_factory=state_factory, ownership=ownership)
        attempt = gate['attempt']
        phase = 'inputs'
        verifier = {'storage_protection_verifier': store.storage_protection_verifier}
        chain = (state_factory or chain_state_store.ChainStateStore)(
            store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id, **verifier)
        state, _, _ = chain.read()
        inspection = json.loads(chain_stage_output.read(environment, chain_id, 'platform', 'deploy', platform_attempt,
                                                         'cluster-inspection.json', store=store))
        _require_platform_apply(state, platform_attempt, inspection)
        platform_review_raw = chain_stage_output.read(environment, chain_id, 'platform', 'plan', platform_attempt,
                                                      'stage.json', store=store)
        platform_review = json.loads(platform_review_raw)
        platform_stage = platform_review['stages']['platform']
        bound = {row['path']: row['sha256'] for row in platform_stage['bound_files']}
        credentials = (credential_reader or (lambda: None))()
        if credentials is None:
            secret_store = (secret_factory or chain_secret_store.ChainSecretStore)(
                store.client, store.bucket, store.account_id, store.kms_key_arn, environment,
                gate['deployment_generation'], **verifier)
            credentials = json.loads(secret_store.read('runner-inputs')[0])
        if (not isinstance(masterdata_cache_key, str) or len(masterdata_cache_key) != 64 or
                any(ch not in '0123456789abcdef' for ch in masterdata_cache_key) or
                not isinstance(masterdata_contract_sha256, str) or len(masterdata_contract_sha256) != 64 or
                any(ch not in '0123456789abcdef' for ch in masterdata_contract_sha256)):
            raise ValueError('The source-bound masterdata contract identity is required')
        prefix = 'environments/%s/cache/masterdata-contract/v1/%s/' % (environment, masterdata_cache_key)
        def read_cache_file(name):
            body = store.client.get_object(Bucket=store.bucket, ExpectedBucketOwner=store.account_id,
                                           Key=prefix + name)['Body']
            try:
                return body.read()
            finally:
                if hasattr(body, 'close'):
                    body.close()
        record = json.loads(read_cache_file('binding.json'))
        masterdata_contract = read_cache_file('contract.json')
        if (record.get('schema_version') != 1 or record.get('cache_key') != masterdata_cache_key or
                record.get('contract_sha256') != masterdata_contract_sha256 or
                hashlib.sha256(masterdata_contract).hexdigest() != masterdata_contract_sha256):
            raise ValueError('The source-bound masterdata cache record differs')
        lock = lock or json.loads((KIT / 'upstream-lock.json').read_bytes())
        with tempfile.TemporaryDirectory(prefix='mosip-review-', dir=workdir) as directory:
            os.chmod(directory, 0o700)
            root = Path(directory)
            platform_root = root / 'platform'
            (platform_restorer or chain_restore.restore)(environment, chain_id, 'platform', platform_attempt,
                bundle_sha256, platform_root, hashlib.sha256(platform_review_raw).hexdigest(), store=store)
            from kit_environments import kit_configuration
            from profile_mosip_inputs import compile_profile_mosip
            from profile_render import esignet_inputs
            from profile_selection import for_environment, kept_names, module_components
            import artifact_cache
            import selection_template as st
            selection = for_environment(ke.environment(environment, config))
            size = ke.environment(environment, config)['size']
            cache = root / 'charts-cache'
            artifact_cache.materialize_charts(store.client, store.bucket, store.account_id, environment, lock, cache)
            import runner_credentials
            runner_credentials._validate_bundle(credentials, lock, cache)
            auth = json.loads((platform_root / 'inputs/external/minio.json').read_bytes())['values']['auth']
            if (auth.get('rootUser') != credentials['mosip']['minio_root_user'] or
                    auth.get('rootPassword') != credentials['mosip']['minio_root_password']):
                raise ValueError('Platform and retained MOSIP object-store credentials differ')
            effective_lock = esignet_inputs(environment, cache)['lock'] if kept_names(selection, 'esignet') else lock
            args = {'Bucket': store.bucket, 'ExpectedBucketOwner': store.account_id}
            helm_row = next((row for row in effective_lock['foundation_artifacts']
                             if row.get('name') == 'helm' and row.get('platform') == 'linux-amd64'), None)
            if helm_row is None:
                raise ValueError('The lock has no Linux Helm binary')
            helm_raw = artifact_cache._read(store.client, args, artifact_cache.object_key(environment, helm_row['sha256']))
            if hashlib.sha256(helm_raw).hexdigest() != helm_row['sha256']:
                raise ValueError('The cached Helm archive differs from its locked digest')
            (cache / helm_row['cache_filename']).write_bytes(helm_raw)
            inputs = compile_profile_mosip(kit_configuration(environment), credentials['mosip'], cache,
                                           effective_lock, selection, size)
            charts = {}
            from profile_render import chart_row
            for component in module_components(selection):
                row = chart_row(effective_lock, component['layer'], component['name'])
                raw = (cache / row['cache_filename']).read_bytes()
                if hashlib.sha256(raw).hexdigest() != row['sha256']:
                    raise ValueError('A MOSIP chart differs from its locked digest')
                charts[component['name']] = raw
            kubectl_sha = next(sha for path, sha in bound.items() if path.endswith('/tools/kubectl'))
            import workload_contract as wc
            helm = wc.helm_binary(effective_lock, [cache])
            contract = (contract_fn or _workload_contract)(environment, inputs, charts, platform_root, effective_lock, helm)
            import reference_template as rt
            import review_preparation
            review, files = st.mosip_template(environment, json.loads((platform_root / 'main.tfvars.json').read_bytes())['configuration'],
                inputs, charts, kubectl_sha, actions['sha'], now, integration_lock=json.dumps(effective_lock).encode(),
                workload_contract=contract, masterdata_contract=masterdata_contract)
            files['tools/kubectl'] = platform_root / 'tools/kubectl'
            bundle = root / 'bundle'
            rt.write_review(review, files, bundle)
            phase = 'handoff'
            hosts = lambda name: chain_stage_output.read(environment, chain_id, 'hosts', 'deploy', hosts_attempt, name, store=store)
            capacity = lambda name: chain_stage_output.read(environment, chain_id, 'capacity', 'deploy', capacity_attempt, name, store=store)
            def fetch_for(run_id):
                source = hosts if int(run_id) == 1000 + hosts_attempt else capacity
                def fetch(name, target):
                    Path(target).write_bytes(source(name)); Path(target).chmod(0o600)
                return fetch
            from review_preparation import live_cluster_uid
            rebound = (handoff_fn or review_preparation.cluster_handoff)(
                review, bundle, '%dx%d' % (1000 + hosts_attempt, 2000 + capacity_attempt), fetch_for,
                live_cluster_uid)
            raw = (json.dumps(rebound, indent=2) + '\n').encode()
            (bundle / 'stage.json').write_bytes(raw)
            sealed = hosts_review_runner.archive(bundle)
            out = root / 'out'; out.mkdir(mode=0o700)
            (out / 'bundle.tar').write_bytes(sealed); (out / 'stage.json').write_bytes(raw)
            (retainer or chain_stage_output.retain)(environment, chain_id, 'mosip', 'plan', attempt, out,
                                                     ['bundle.tar', 'stage.json'], store=store)
        return {'chain_id': chain_id, 'stage': 'mosip', 'attempt': attempt,
                'review_sha256': hashlib.sha256(raw).hexdigest(), 'bundle_sha256': hashlib.sha256(sealed).hexdigest(),
                'review_issued_at': now.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
    except chain_gate.GateRefused:
        raise MosipReviewFailure('gate') from None
    except Exception as exc:
        failure = MosipReviewFailure(phase)
        failure.detail = type(exc).__name__ + ': ' + str(exc)[:200].replace(chr(10), ' ')
        raise failure from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('environment', 'chain-id', 'platform-attempt', 'hosts-attempt', 'capacity-attempt', 'bundle-sha256'):
        parser.add_argument('--' + name, required=True, type=int if name.endswith('attempt') else str)
    parser.add_argument('--masterdata-cache-key', required=True)
    parser.add_argument('--masterdata-contract-sha256', required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'), 'sha': env.get('GITHUB_SHA'),
               'actor': env.get('GITHUB_ACTOR'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    try:
        result = build(args.environment, args.chain_id, args.platform_attempt, args.hosts_attempt,
                       args.capacity_attempt, args.bundle_sha256, actions=actions,
                       masterdata_cache_key=args.masterdata_cache_key,
                       masterdata_contract_sha256=args.masterdata_contract_sha256)
    except MosipReviewFailure as failure:
        parser.error('MOSIP review failed closed at ' + str(failure) + ' (' + getattr(failure, 'detail', '') + ')')
    print(json.dumps(result, sort_keys=True))
    if env.get('GITHUB_OUTPUT'):
        with open(env['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
            for key in ('review_sha256', 'bundle_sha256', 'review_issued_at', 'attempt'):
                stream.write('%s=%s\n' % (key, result[key]))


if __name__ == '__main__':
    main()

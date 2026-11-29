#!/usr/bin/env python3
"""Populate or verify the immutable artifact cache from a GitHub Actions runner.

The protected store is verified first. `populate` (also what the chain runs before it creates capacity) is cache first: a cached blob is reused only after its content is hashed and matches its locked digest (parallel, streamed),
a missing one is fetched over HTTPS from its pinned source, verified, written once and read back, a corrupt one is replaced only
with verified pinned bytes, and the manifest is written last. Failures name the artifact and a fixed status
(unavailable, rejected, denied, ambiguous) and nothing else. `verify` is read-only. Neither proves a deployment.
"""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/operations'))
sys.path.insert(0, str(ROOT / 'scripts/implementation'))

import artifact_cache
import artifact_cache_selftest
import chain_store_aws_cli
import masterdata_contract_runner as runner


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--mode', choices=('populate', 'verify', 'selftest'), default='populate')
    args = parser.parse_args(argv)
    os.umask(0o077)
    if os.environ.get('GITHUB_ACTIONS') != 'true':
        parser.error('This command requires a GitHub Actions runner')
    actions = {'repository': os.environ.get('GITHUB_REPOSITORY'), 'ref': os.environ.get('GITHUB_REF')}
    phase = 'protected_store_check'
    try:
        scope, bucket, kms_arn = runner._protected_store(args.environment, actions)
        client = chain_store_aws_cli.ChainStoreAwsCli(scope['region'])
        lock_bytes = (ROOT / 'upstream-lock.json').read_bytes()
        os_inputs = (artifact_cache.os_input_bytes(ROOT))
        phase = args.mode
        if args.mode == 'selftest':
            import subprocess
            version = subprocess.run(['aws', '--version'], capture_output=True, text=True).stdout.split()[0:1]
            print(json.dumps(artifact_cache_selftest.run(client, bucket, scope['account'], kms_arn, args.environment,
                                                          os.environ.get('GITHUB_RUN_ID', '') + '-' + os.environ.get('GITHUB_RUN_ATTEMPT', '1'),
                                                          cli_version=version[0] if version else None), sort_keys=True))
            return
        import kit_environments as ke
        reference = ke.environment(args.environment, ke.load())['profile'] == 'rdi-reference'
        extras = {}
        if args.mode == 'populate':
            result = artifact_cache.populate(client, bucket, scope['account'], kms_arn, args.environment, lock_bytes,
                                              fetch=artifact_cache.fetch_https, os_inputs=os_inputs)
            if reference:
                phase = 'populate_reference'
                extras = artifact_cache.populate_reference_extras(client, bucket, scope['account'], kms_arn, args.environment,
                                                                  fetch=artifact_cache.fetch_https)
            phase = 'verify'
        result = {**result, **artifact_cache.verify(client, bucket, scope['account'], args.environment, lock_bytes, os_inputs)} \
            if args.mode == 'populate' else artifact_cache.verify(client, bucket, scope['account'], args.environment, lock_bytes, os_inputs)
        if args.mode == 'populate' and (result['unaccounted'] or result['uncovered']):
            # A locked artifact with no pinned source cannot be prepared. Refuse now rather than at the hosts review.
            raise artifact_cache.AcquisitionFailed(
                [('unavailable', name) for name in list(result['uncovered']) + list(result['unaccounted'])],
                {'reused': result['reused'], 'fetched': result['fetched'], 'repaired': result['repaired'], 'failed': 0})
        if reference:
            # Read-only proof that every reference-only blob is present and matches its pinned digest.
            import tempfile
            phase = 'verify_reference'
            with tempfile.TemporaryDirectory(prefix='reference-cache-') as scratch:
                extras['reference_verified'] = artifact_cache.materialize_reference_extras(
                    client, bucket, scope['account'], args.environment, scratch)
        result.update(extras)
    except artifact_cache_selftest.SelfTestFailure as exc:
        parser.error('Artifact cache self-test failed closed at ' + exc.step)
    except artifact_cache.AcquisitionFailed as exc:
        # Public pinned artifact names and fixed status words only: never a URL, bucket, key or store message.
        counts = {key: exc.report[key] for key in ('reused', 'fetched', 'repaired', 'failed')}
        parser.error('Artifact cache failed closed at ' + phase + ' (' + json.dumps(counts, sort_keys=True) + '; ' +
                     ', '.join('%s %s' % pair for pair in exc.failures[:20]) + (' and %d more' % (len(exc.failures) - 20) if len(exc.failures) > 20 else '') + ')')
    except artifact_cache.ArtifactFailure as exc:
        parser.error('Artifact cache failed closed at ' + phase + ' (' + exc.status + ' ' + exc.name + ')')
    except Exception as exc:
        code = getattr(exc, 'code', None)
        # Artifact sources are public URLs and locked digests; the exception type and a short message are safe to show.
        detail = type(exc).__name__ + ': ' + str(exc)[:160].replace('\n', ' ')
        parser.error('Artifact cache failed closed at ' + phase + (' ' + code if isinstance(code, str) and code.isalnum() else '') + ' (' + detail + ')')
    print(json.dumps(result, sort_keys=True))
    output = os.environ.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('entries=%d\n' % result['entries'])
            stream.write('uncovered=%s\n' % ','.join(result['uncovered']))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Exercise package tamper detection and fail-closed draft deployment gating."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--lock', type=Path, required=True)
    p.add_argument('--cache', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    original = json.loads(a.lock.read_text())
    chart = next(c for c in original['charts'] if c['status'] == 'package_verified')
    source = a.cache / chart['cache_filename']
    source_digest = hashlib.sha256(source.read_bytes()).hexdigest()
    kit = Path(__file__).resolve().parents[2]
    checks = []
    with tempfile.TemporaryDirectory(prefix='lock-gate-', dir=a.cache) as tmp:
        root = Path(tmp)
        cache = root / 'cache'
        cache.mkdir(mode=0o700)
        sample = dict(original, charts=[chart])
        lock = root / 'lock.json'
        lock.write_text(json.dumps(sample))
        target = cache / chart['cache_filename']
        target.write_bytes(source.read_bytes())

        def run(mode, expected):
            out = root / 'result.json'
            cmd = ['python3', str(kit / 'scripts/operations/verify_upstream_lock.py'),
                   '--lock', str(lock), '--cache', str(cache), '--output', str(out)] + mode
            r = subprocess.run(cmd, capture_output=True, text=True)
            result = json.loads(out.read_text())
            assert r.returncode == expected
            return result

        assert run(['--packages-only'], 0)['all_passed']
        checks.append({'check': 'unaltered_cached_package_passes', 'pass': True})
        data = bytearray(target.read_bytes())
        data[-1] ^= 1
        target.write_bytes(data)
        report = run(['--packages-only'], 1)
        assert report['checks'][0]['reason'] == 'Chart package bytes changed'
        checks.append({'check': 'one_changed_byte_is_rejected', 'pass': True})
        target.write_bytes(source.read_bytes())
        # A manually flipped draft flag must not turn unimplemented verification
        # into deployment permission.
        sample['status'] = 'complete'
        sample['deployment_groups']['foundation']['ready'] = True
        lock.write_text(json.dumps(sample))
        for group in ['foundation', 'prereq', 'external', 'mosip', 'acceptance']:
            sample['deployment_groups'][group]['ready'] = True
            lock.write_text(json.dumps(sample))
            report = run(['--require-group', group], 1)
            assert not report['deployment_accepted'] and not report['all_passed']
            assert report['checks'][-1]['check'] == 'complete_group_lock'
            assert report['checks'][-1]['group'] == group
            checks.append({'check': 'draft_group_denied_even_if_readiness_flag_is_flipped',
                           'group': group, 'pass': True})
        sample['charts'][0] = dict(chart)
        del sample['charts'][0]['sha256']
        lock.write_text(json.dumps(sample))
        report = run(['--packages-only'], 1)
        assert not report['checks'][0]['pass']
        checks.append({'check': 'missing_package_pin_is_rejected', 'pass': True})
        # A complete temporary bundle exercises the real verification path.
        # It has no cloud resources/releases and cannot authorize a real group.
        sha = lambda data: hashlib.sha256(data).hexdigest()
        artifact = root / 'synthetic-artifact'
        configuration = root / 'configuration.json'
        artifact.write_bytes(b'synthetic artifact, never executed\n')
        config = {'profile': 'rdi-reference', 'environment': 'test-gate', 'domain': 'test.invalid',
                  'cluster_id': 'synthetic-gate-check', 'offline_fixture': False, 'workload_values': {}}
        configuration.write_text(json.dumps(config))
        sample = dict(original, charts=[],
                      group_artifacts={'foundation': {'synthetic': sha(artifact.read_bytes())}})
        lock.write_text(json.dumps(sample))
        bound = lambda path: {'path': path.name, 'sha256': sha(path.read_bytes())}
        bundle = {'schema_version': 1, 'group': 'foundation', 'lock_sha256': sha(lock.read_bytes()),
                  'configuration': bound(configuration), 'dependencies': {}, 'releases': [],
                  'artifacts': {'synthetic': bound(artifact)}}
        bundle_path = root / 'bundle.json'

        def group_run(expected):
            bundle_path.write_text(json.dumps(bundle))
            return run(['--require-group', 'foundation', '--group-bundle', str(bundle_path)], expected)

        assert group_run(0)['all_passed']
        checks.append({'check': 'complete_synthetic_bundle_passes_real_checks_without_execution', 'pass': True})
        artifact.write_bytes(b'changed synthetic artifact\n')
        assert not group_run(1)['all_passed']
        checks.append({'check': 'changed_bundle_artifact_denied', 'pass': True})
        artifact.write_bytes(b'synthetic artifact, never executed\n')
        config['offline_fixture'] = True
        configuration.write_text(json.dumps(config))
        bundle['configuration'] = bound(configuration)
        assert not group_run(1)['all_passed']
        checks.append({'check': 'offline_configuration_denied_even_with_rebound_hash', 'pass': True})
    assert hashlib.sha256(source.read_bytes()).hexdigest() == source_digest
    checks.append({'check': 'real_upstream_cache_unchanged_and_fixture_removed', 'pass': True})
    result = {'checks': checks, 'all_passed': True, 'fixture_package_sha256': source_digest,
              'scope': 'One-package synthetic tamper/gate fixture; not complete release validation',
              'command': ['python3', 'scripts/implementation/check_upstream_lock_gate.py',
                          '--lock', str(a.lock), '--cache', str(a.cache), '--output', str(a.output)],
              'checker_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    a.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()

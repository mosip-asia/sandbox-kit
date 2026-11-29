#!/usr/bin/env python3
"""Verify cached packages and a concrete deployment-group input bundle.

Readiness booleans never authorize deployment. The supplied bundle must bind the
current lock, configuration, exact release set, manifests and prerequisite bundles.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from collect_upstream_charts import archive_inventory


def verify_bundle(lock, lock_digest, cache, bundle_path, group, seen=None):
    from build_kit_values import validate_configuration
    from render_reference_charts import documents
    from verify_effective_manifests import inspect
    seen = set() if seen is None else seen
    identity = (group, str(bundle_path.resolve()))
    if identity in seen:
        raise ValueError('Cyclic deployment-group dependency')
    seen.add(identity)
    bundle = json.loads(bundle_path.read_bytes())
    if bundle.get('schema_version') != 1 or bundle.get('group') != group or bundle.get('lock_sha256') != lock_digest:
        raise ValueError('Group bundle differs from selected group/current lock')

    def bound_file(row):
        path = bundle_path.parent / row['path']
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != row['sha256']:
            raise ValueError('Group input bytes changed')
        return path, raw

    _, raw = bound_file(bundle['configuration'])
    config = json.loads(raw)
    validate_configuration(config)
    if config['offline_fixture'] or not config['cluster_id'] or 'fixture' in config['cluster_id'].lower():
        raise ValueError('Offline/unknown runtime configuration cannot authorize deployment')
    required_dependencies = {'foundation': [], 'prereq': ['foundation'], 'external': ['prereq'],
                             'mosip': ['external'], 'acceptance': ['mosip']}[group]
    dependencies = bundle.get('dependencies', {})
    if set(dependencies) != set(required_dependencies):
        raise ValueError('Missing or unexpected prerequisite group bundle')
    for dependency, row in dependencies.items():
        path, _ = bound_file(row)
        dependency_bundle = json.loads(path.read_bytes())
        if dependency_bundle['configuration']['sha256'] != bundle['configuration']['sha256']:
            raise ValueError('Prerequisite belongs to a different environment configuration')
        verify_bundle(lock, lock_digest, cache, path, dependency, seen)

    # The lock pins dependencies (releases and group_artifacts below), not the Kit's own bootstrap code.
    # TODO(final sign-off): decide whether to pin the Kit consumers of each group again
    # (see future-modifications-proposal.md, "Pin Kit sources at sign-off").
    expected = {(use['layer'], use['release']) for chart in lock['charts'] for use in chart['uses'] if use['layer'] == group}
    releases = bundle.get('releases', [])
    actual = {(row['group'], row['release']) for row in releases}
    if len(actual) != len(releases) or actual != expected:
        raise ValueError('Deployment-group release set is incomplete or duplicated')
    for release in releases:
        _, raw = bound_file(release['manifest'])
        if inspect(documents(raw), lock):
            raise ValueError('Effective manifest image/source/exclusion checks failed')
    # Every additional bootstrap/tool/data artifact is selected by the lock,
    # including groups with no Helm releases. No unconstrained extra files.
    required_artifacts = lock.get('group_artifacts', {}).get(group)
    if not required_artifacts or set(bundle.get('artifacts', {})) != set(required_artifacts):
        raise ValueError('Complete transitive artifact closure is not locked for this group')
    for name, digest in required_artifacts.items():
        _, raw = bound_file(bundle['artifacts'][name])
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError('Bootstrap/tool/data artifact differs from reviewed lock')
    seen.remove(identity)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--lock', type=Path, required=True)
    p.add_argument('--cache', type=Path, required=True)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--packages-only', action='store_true')
    mode.add_argument('--require-group', choices=['foundation', 'prereq', 'external', 'mosip', 'acceptance'])
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--group-bundle', type=Path, help='Protected, hash-bound effective inputs and dependency bundles')
    a = p.parse_args()
    lock = json.loads(a.lock.read_text())
    if lock.get('schema_version') != 1 or lock.get('profile') != 'rdi-reference':
        p.error('Unsupported lock schema/profile')
    if lock.get('sources') != {'allen': '44d1186362f1b1a2c2c2ca0774307d3ff6db438a',
                               'infra_demo': '9b708fefbda9af5dd0b566317a2ce3b25d76dfe9'}:
        p.error('Lock differs from selected source revisions')
    from esignet_contract import scope
    scope(lock)
    checks = []
    for chart in lock['charts']:
        result = {'chart': chart['chart'], 'version': chart['version'], 'pass': False}
        try:
            if chart['status'] != 'package_verified':
                raise ValueError(chart.get('reason', 'Chart package unresolved'))
            digest = chart['sha256']
            if len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
                raise ValueError('Invalid package digest')
            if chart['cache_filename'] != digest + '.tgz':
                raise ValueError('Cache path must be content-addressed without traversal')
            data = (a.cache / chart['cache_filename']).read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError('Chart package bytes changed')
            if chart['repository'] and chart.get('index_digest_sha256') != digest:
                raise ValueError('Index/package digest mismatch')
            if archive_inventory(data) != chart['inventory']:
                raise ValueError('Package metadata/dependency inventory changed')
            result['pass'] = True
        except (ValueError, OSError, KeyError) as e:
            result['reason'] = str(e)
        checks.append(result)
    if a.require_group:
        result = {'check': 'complete_group_lock', 'group': a.require_group, 'pass': False}
        try:
            if a.group_bundle is None:
                raise ValueError('A concrete group bundle is required; readiness flags are insufficient')
            verify_bundle(lock, hashlib.sha256(a.lock.read_bytes()).hexdigest(), a.cache,
                          a.group_bundle, a.require_group)
            result['pass'] = True
        except (ValueError, OSError, KeyError, TypeError) as error:
            result['reason'] = str(error)
        checks.append(result)
    report = {'lock_sha256': hashlib.sha256(a.lock.read_bytes()).hexdigest(),
              'mode': 'packages-only' if a.packages_only else 'require-group',
              'checks': checks, 'all_passed': all(c['pass'] for c in checks),
              'deployment_accepted': False}
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'all_passed': report['all_passed'], 'checks': len(checks),
                      'failures': sum(not c['pass'] for c in checks), 'deployment_accepted': False}))
    if not report['all_passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()

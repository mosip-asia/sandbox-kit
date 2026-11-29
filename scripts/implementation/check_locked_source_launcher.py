#!/usr/bin/env python3
"""Exercise launcher rejection/exit propagation with isolated synthetic Git.

No network, upstream code, database or cloud access. Only the explicit execution
fixture may invoke a synthetic deploy script that writes a marker and returns 23.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


FAKE_GIT = r'''
import os, pathlib, sys
args = sys.argv[1:]
cwd = None
while args and args[0] in ['-c', '-C']:
    if args[0] == '-C': cwd = pathlib.Path(args[1])
    args = args[2:]
op = args[0]
if op == 'fetch':
    assert args[-1] == os.environ['KIT_SOURCE_COMMIT']
    sys.exit(52 if os.environ.get('KIT_FIXTURE_FAIL_FETCH') else 0)
if op == 'checkout':
    assert '--detach' in args and args[-1] == 'FETCH_HEAD'
    target = cwd / 'db_scripts/mosip_audit'
    target.mkdir(parents=True)
    (target / 'deploy.sh').write_text('printf executed > "$KIT_FIXTURE_MARKER"\nexit 23\n')
if op == 'rev-parse': print('0'*40 if os.environ.get('KIT_FIXTURE_WRONG_HEAD') else os.environ['KIT_SOURCE_COMMIT'])
if op == '--version': print('synthetic Git fixture')
if op == 'clone': raise AssertionError('Mutable branch clone must not be used')
'''


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    launcher = Path(__file__).resolve().parents[1]/'operations/locked_source_launcher.sh'
    checks = []
    with tempfile.TemporaryDirectory(prefix='kit-source-launcher-test-') as temp:
        root = Path(temp)
        fake = root/'git'
        fake.write_text('#!' + sys.executable + '\n' + FAKE_GIT)
        fake.chmod(0o700)
        marker = root/'executed'
        env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ['PATH'],
                   KIT_SOURCE_REPOSITORY='https://github.com/mosip/audit-manager.git',
                   KIT_SOURCE_COMMIT='c9bfb0ab39ceadd8564daa49dafcde60143df1f2',
                   DB_SCRIPTS_DIR='mosip_audit', KIT_FIXTURE_MARKER=str(marker))

        def run(name, changes, expected, checkout=True, executed=False):
            if marker.exists():
                marker.unlink()
            cmd = ['/bin/sh', str(launcher), 'postgres-init'] + (['--execute-reviewed-bootstrap'] if checkout == 'execute' else ['--checkout-only'] if checkout else [])
            result = subprocess.run(cmd, env=dict(env, **changes), capture_output=True, text=True, timeout=15)
            assert result.returncode == expected, (name, result.returncode, result.stderr)
            assert marker.exists() == executed, name
            checks.append({'check': name, 'pass': True, 'exit_code': result.returncode,
                           'synthetic_deploy_executed': marker.exists()})
        run('checkout_only_never_executes_bootstrap', {}, 0)
        run('floating_ref_rejected_before_checkout', {'KIT_SOURCE_COMMIT': 'demo'}, 1)
        run('unexpected_repository_rejected', {'KIT_SOURCE_REPOSITORY': 'https://example.invalid/source'}, 1)
        run('fetch_failure_aborts_before_bootstrap', {'KIT_FIXTURE_FAIL_FETCH': '1'}, 52)
        run('wrong_head_aborts_before_bootstrap', {'KIT_FIXTURE_WRONG_HEAD': '1'}, 1)
        run('unsafe_schema_path_rejected', {'DB_SCRIPTS_DIR': '../elsewhere'}, 1)
        run('unimplemented_bootstrap_path_denied', {}, 78, checkout=False)
        run('explicit_synthetic_bootstrap_exit_propagates', {}, 23, checkout='execute', executed=True)
        run('execution_fetch_failure_cannot_start_bootstrap', {'KIT_FIXTURE_FAIL_FETCH': '1'}, 52, checkout='execute')
    report = {'checks': checks, 'all_passed': True, 'network_access': False,
              'upstream_code_executed': False, 'fixture_removed': True,
              'launcher_sha256': hashlib.sha256(launcher.read_bytes()).hexdigest(),
              'checker_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'all_passed': True, 'checks': len(checks), 'upstream_code_executed': False}))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Checkout-only Linux smoke check in two locked upstream consumer images.

Runs the Kit launcher with --checkout-only, no AWS credentials, databases,
private network, package installation or upstream bootstrap execution.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--local-checkout-only', action='store_true', help='Use workstation shell/Git instead of Docker; does not establish Linux image compatibility')
    a = p.parse_args()
    kit = Path(__file__).resolve().parents[2]
    raw = (kit/'upstream-lock.json').read_bytes()
    lock = json.loads(raw)
    launcher = kit/'scripts/operations/locked_source_launcher.sh'
    a.output.mkdir(parents=True, exist_ok=False)
    checks = []
    schemas = sorted(s['purpose'] for s in lock['resolved_config_data_sources'] if s['purpose'].startswith('schema:'))
    if set(schemas) != {'schema:' + name for name in lock['configuration_sources']['database_branches']}:
        p.error('Schema source coverage differs from the selected reference')
    cases = [('postgres-init', purpose, 'mosipid/postgres-init') for purpose in schemas]
    cases.append(('masterdata-loader', 'masterdata-loader', 'mosipid/masterdata-loader'))
    for mode, purpose, repository in cases:
        source, = [s for s in lock['resolved_config_data_sources'] if s['purpose'] == purpose and s['status'] == 'resolved']
        image, = [i for i in lock['reference_image_manifests'] if i['repository'] == repository]
        locator = 'docker.io/' + repository + '@' + image['linux_amd64_digest']
        command = ['docker', 'run', '--rm', '--platform', 'linux/amd64', '--entrypoint', '/bin/sh',
                   '--mount', 'type=bind,src=' + str(launcher) + ',dst=/opt/kit-launcher.sh,readonly',
                   '--env', 'KIT_SOURCE_REPOSITORY=' + source['repository'],
                   '--env', 'KIT_SOURCE_COMMIT=' + source['commit']]
        if mode == 'postgres-init':
            # The cached, content-verified postgres-init chart maps all 15
            # selected scriptsDir fields to their corresponding schema keys.
            command += ['--env', 'DB_SCRIPTS_DIR=' + purpose.removeprefix('schema:')]
        command += [locator, '/opt/kit-launcher.sh', mode, '--checkout-only']
        env = None
        if a.local_checkout_only:
            import os
            env = dict(os.environ, KIT_SOURCE_REPOSITORY=source['repository'], KIT_SOURCE_COMMIT=source['commit'])
            if mode == 'postgres-init':
                env['DB_SCRIPTS_DIR'] = purpose.removeprefix('schema:')
            command = ['/bin/sh', str(launcher), mode, '--checkout-only']
        run = subprocess.run(command, capture_output=True, text=True, timeout=600, env=env)
        log = a.output/(purpose.replace(':', '-') + '.log')
        log.write_text(run.stdout + run.stderr)
        observed = None
        try:
            observed = json.loads(run.stdout.strip())
        except ValueError:
            pass
        expected = {'source_revision': source['commit'], 'source_path_verified': True, 'upstream_executed': False}
        checks.append({'consumer': mode, 'purpose': purpose, 'source_commit': source['commit'], 'image_digest': image['linux_amd64_digest'],
                       'exit_code': run.returncode, 'passed': run.returncode == 0 and observed == expected,
                       'command': command, 'log': log.name, 'log_sha256': hashlib.sha256(log.read_bytes()).hexdigest()})
    result = {'checks': checks, 'all_passed': all(c['passed'] for c in checks),
              'lock_sha256': hashlib.sha256(raw).hexdigest(), 'launcher_sha256': hashlib.sha256(launcher.read_bytes()).hexdigest(),
              'aws_access': False, 'package_installation': False, 'upstream_bootstrap_executed': False,
              'all_schema_sources_checked': len(checks) == len(schemas) + 1,
              'execution_platform': 'workstation_checkout_only' if a.local_checkout_only else 'locked_linux_amd64_images',
              'full_dependency_closure_verified': False,
              'deployment_accepted': False, 'checker_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    (a.output/'source-checkout-results.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'all_passed': result['all_passed'], 'cases': len(checks), 'deployment_accepted': False}))
    if not result['all_passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Review checkout-only results against the exact published Kit Git objects."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zipfile


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['artifact', 'kit', 'output']:
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--artifact-sha256', required=True)
    p.add_argument('--published-revision', required=True)
    a = p.parse_args()
    if not re.fullmatch('[0-9a-f]{40}', a.published_revision):
        p.error('Use the full published commit ID')
    raw = a.artifact.read_bytes()
    sha = lambda data: hashlib.sha256(data).hexdigest()
    if sha(raw) != a.artifact_sha256:
        p.error('Artifact ZIP differs from the upload log digest')

    def source(path):
        return subprocess.check_output(['git', '-C', str(a.kit), 'show', a.published_revision + ':' + path])
    lock_bytes = source('upstream-lock.json')
    lock = json.loads(lock_bytes)
    launcher_sha = sha(source('scripts/operations/locked_source_launcher.sh'))
    checker_sha = sha(source('scripts/implementation/check_locked_source_images.py'))
    expected = {s['purpose']: s for s in lock['resolved_config_data_sources']
                if s['purpose'].startswith('schema:') or s['purpose'] == 'masterdata-loader'}
    images = {i['repository']: i for i in lock['reference_image_manifests']}
    with zipfile.ZipFile(a.artifact) as archive:
        names = archive.namelist()
        expected_names = {'source-checkout-results.json'} | {key.replace(':', '-') + '.log' for key in expected}
        if len(names) != len(set(names)) or set(names) != expected_names:
            p.error('Unexpected or missing source result members')
        if sum(m.file_size for m in archive.infolist()) > 8*1024*1024:
            p.error('Oversized source result metadata')
        result = json.loads(archive.read('source-checkout-results.json'))
        assert result['lock_sha256'] == sha(lock_bytes)
        assert result['launcher_sha256'] == launcher_sha and result['checker_sha256'] == checker_sha
        assert result['execution_platform'] == 'locked_linux_amd64_images'
        assert result['all_passed'] and result['all_schema_sources_checked']
        for key in ['aws_access', 'package_installation', 'upstream_bootstrap_executed', 'deployment_accepted']:
            assert result[key] is False
        assert len(result['checks']) == len(expected)
        assert {c['purpose'] for c in result['checks']} == set(expected)
        checked = []
        for row in result['checks']:
            purpose = row['purpose']
            selected = expected[purpose]
            mode = 'masterdata-loader' if purpose == 'masterdata-loader' else 'postgres-init'
            image = images['mosipid/' + mode]
            assert row['consumer'] == mode and row['source_commit'] == selected['commit']
            assert row['image_digest'] == image['linux_amd64_digest']
            assert row['exit_code'] == 0 and row['passed'] is True
            assert row['log'] == purpose.replace(':', '-') + '.log'
            log = archive.read(row['log'])
            assert sha(log) == row['log_sha256']
            command = row['command']
            mount = command[8]
            assert re.fullmatch(r'type=bind,src=/home/runner/work/[^/,]+/[^/,]+/scripts/operations/locked_source_launcher\.sh,dst=/opt/kit-launcher\.sh,readonly', mount)
            wanted = ['docker', 'run', '--rm', '--platform', 'linux/amd64', '--entrypoint', '/bin/sh', '--mount', mount,
                      '--env', 'KIT_SOURCE_REPOSITORY=' + selected['repository'], '--env', 'KIT_SOURCE_COMMIT=' + selected['commit']]
            if mode == 'postgres-init':
                wanted += ['--env', 'DB_SCRIPTS_DIR=' + purpose.removeprefix('schema:')]
            wanted += ['docker.io/mosipid/' + mode + '@' + image['linux_amd64_digest'], '/opt/kit-launcher.sh', mode, '--checkout-only']
            assert command == wanted
            summaries = [json.loads(line) for line in log.decode().splitlines() if line.startswith('{"source_revision"')]
            assert summaries == [{'source_revision': selected['commit'], 'source_path_verified': True, 'upstream_executed': False}]
            checked.append({'purpose': purpose, 'source_commit': selected['commit'], 'image_digest': row['image_digest'],
                            'log_sha256': sha(log), 'git_versions': re.findall(r'^git version .+$', log.decode(), re.M), 'passed': True})
    report = {'artifact_sha256': sha(raw), 'published_revision': a.published_revision,
              'published_lock_sha256': sha(lock_bytes), 'launcher_sha256': launcher_sha, 'checker_sha256': checker_sha,
              'cases': checked, 'all_passed': True, 'schema_cases': len(expected)-1, 'masterdata_cases': 1,
              'source_checkout_compatibility_verified': True, 'transitive_source_closure_verified': False,
              'effective_kit_wrapper_injection_verified': False, 'deployment_accepted': False,
              'reviewer_sha256': sha(Path(__file__).read_bytes())}
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'all_passed': True, 'cases': len(checked), 'deployment_accepted': False}))


if __name__ == '__main__':
    main()

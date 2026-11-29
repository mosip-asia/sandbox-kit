#!/usr/bin/env python3
"""Verify the frozen replay ZIP against published Kit objects and its APT log."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zipfile


def review(artifact, digest, kit, revision):
    sha = lambda raw: hashlib.sha256(raw).hexdigest()
    raw = artifact.read_bytes()
    if sha(raw) != digest or not re.fullmatch('[0-9a-f]{40}', revision):
        raise ValueError('Unexpected upload digest or publication revision')

    def published(path):
        return subprocess.check_output(['git', '-C', str(kit), 'show', revision + ':' + path], stderr=subprocess.PIPE)
    lock_raw = published('terraform/os-package-lock.json')
    payload_raw = published('terraform/os-package-payloads.json')
    lock = json.loads(lock_raw)
    expected = {row['package']: row for row in lock['packages']}
    with zipfile.ZipFile(artifact) as archive:
        # GitHub nests the files under the uploaded directory; a re-zipped download adds a wrapper. Directory entries
        # carry no data. The result file's own directory is the prefix, and only an expected name is accepted.
        members = [name for name in archive.namelist() if not name.endswith('/')]
        found = [name for name in members if name == 'frozen-os-replay.json' or name.endswith('/frozen-os-replay.json')]
        if len(found) != 1:
            raise ValueError('Expected exactly one frozen-os-replay.json member')
        prefix = found[0][:-len('frozen-os-replay.json')]
        if prefix and prefix.rstrip('/').split('/')[-1] != 'frozen-os-results':
            raise ValueError('Unexpected artifact directory')
        if sorted(members) != sorted([prefix + 'apt-frozen-simulation.log', prefix + 'frozen-os-replay.json']):
            raise ValueError('Unexpected or duplicate artifact members')
        if sum(row.file_size for row in archive.infolist()) > 8 * 1024 * 1024:
            raise ValueError('Oversized result metadata')
        result_raw = archive.read(prefix + 'frozen-os-replay.json')
        result = json.loads(result_raw)
        log = archive.read(prefix + 'apt-frozen-simulation.log')
    if (result['lock_sha256'] != sha(lock_raw) or result['payload_manifest_sha256'] != sha(payload_raw) or
            result['checker_sha256'] != sha(published('scripts/implementation/check_locked_os_replay.py')) or
            result['apt_log_sha256'] != sha(log)):
        raise ValueError('Published implementation, lock, payload manifest or simulation log differs')
    for key, value in {'schema_version': 1, 'all_passed': True, 'empty_installed_state': True,
                       'remote_apt_repositories': [], 'packages_installed': False, 'aws_actions': False,
                       'automatic_retries': 0, 'ami_runtime_validated': False, 'deployment_groups_enabled': []}.items():
        if result.get(key) != value:
            raise ValueError('Unexpected replay execution scope: ' + key)
    rows = {row['package']: row for row in result['packages']}
    if len(rows) != len(result['packages']) or set(rows) != set(expected):
        raise ValueError('Duplicate, missing or additional payload')
    for name, row in rows.items():
        if any(row[key] != expected[name][key] for key in ['version', 'sha256', 'bytes']):
            raise ValueError('Payload result differs from published lock')
        if not re.fullmatch('[0-9a-f]{64}', row['control_sha256']):
            raise ValueError('Missing Debian control observation')
    selected = {row['package']: row['version'] for row in expected.values()}
    log_selected = dict(re.findall(r'^Inst ([a-z0-9+.-]+)(?::amd64)? \(([^\s)]+)', log.decode(), re.M))
    if result['simulation_selected_packages'] != selected or log_selected != selected or re.search(rb'^Remv ', log, re.M):
        raise ValueError('Simulation did not select the exact frozen closure')
    return {'schema_version': 1, 'status': 'verified_frozen_os_replay', 'artifact_sha256': sha(raw),
            'published_kit_revision': revision, 'lock_sha256': sha(lock_raw),
            'payload_manifest_sha256': sha(payload_raw), 'result_sha256': sha(result_raw),
            'simulation_log_sha256': sha(log), 'packages': len(rows),
            'apt_version': result['apt_version'], 'dpkg_version': result['dpkg_version'],
            'packages_installed': False, 'ami_runtime_validated': False, 'deployment_groups_enabled': [],
            'reviewer_sha256': sha(Path(__file__).read_bytes())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['artifact', 'kit', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--artifact-sha256', required=True)
    parser.add_argument('--published-revision', required=True)
    args = parser.parse_args()
    report = review(args.artifact, args.artifact_sha256, args.kit, args.published_revision)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()

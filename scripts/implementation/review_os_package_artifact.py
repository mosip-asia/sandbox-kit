#!/usr/bin/env python3
"""Verify an approved Linux collector artifact without executing its contents.

APT performs version solving on Linux. This independent offline review binds the
input/collector/log hashes and checks every declared dependency has a selected
package. It does not replace signed-index replay or test package installation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import zipfile

from collect_os_packages import fields
from kit_environments import reference_identity


def sha(data):
    return hashlib.sha256(data).hexdigest()


def review(artifact, digest, inputs, collector):
    raw = artifact.read_bytes()
    if sha(raw) != digest:
        raise ValueError('ZIP differs from approved run upload digest')
    cfg_bytes = inputs.read_bytes()
    cfg = json.loads(cfg_bytes)
    with zipfile.ZipFile(artifact) as archive:
        # Directory entries carry no data; only file members are reviewed.
        original = [name for name in archive.namelist() if not name.endswith('/')]
        # GitHub nests the retained files under the uploaded directory (os-lock-results/), and a re-zipped download adds
        # one more wrapper. The lock's own directory is the prefix, but only an expected directory name is accepted.
        locks = [name for name in original if name == 'os-package-lock.json' or name.endswith('/os-package-lock.json')]
        if len(locks) != 1:
            raise ValueError('Expected exactly one os-package-lock.json member')
        prefix = locks[0][:-len('os-package-lock.json')]
        if prefix and prefix.rstrip('/').split('/')[-1] not in ('os-lock-results', 'ami-package-results'):
            raise ValueError('Unexpected artifact directory')
        names = [name[len(prefix):] for name in original if name.startswith(prefix)]
        # Only the older ami-package-results layout duplicated the baseline files outside its directory.
        allowed_outside = {'ami-baseline/ami-baseline.status', 'ami-baseline/ami-baseline.json'} if prefix.endswith('ami-package-results/') else set()
        if (len(original) != len(set(original)) or set(original) - {prefix + name for name in names} - allowed_outside
                or any('..' in name.split('/') or name.startswith('/') for name in original)):
            raise ValueError('Unexpected or duplicate artifact members')
        if sum(m.file_size for m in archive.infolist()) > 32 * 1024 * 1024:
            raise ValueError('Oversized metadata artifact')
        read = lambda name: archive.read(prefix + name)
        lock_bytes = read('os-package-lock.json')
        lock = json.loads(lock_bytes)
        extra = {'ami-baseline.status', 'ami-baseline.json', 'ami-baseline-simulation.log'} if lock.get('ami_baseline') else set()
        if set(names) != {'os-package-lock.json'} | extra | {'apt-' + str(i) + '.log' for i in range(len(lock['commands']))}:
            raise ValueError('Unexpected metadata coverage')
        if extra:
            baseline = lock['ami_baseline']; identity = json.loads(read('ami-baseline.json'))
            if (sha(read('ami-baseline.status')) != baseline['status_sha256']
                    or identity['status_sha256'] != baseline['status_sha256'] or identity['ami'] != cfg['foundation_ami']
                    or identity['owner_account'] != reference_identity()['account'] or identity['packages_installed']
                    or not baseline['no_removals'] or not baseline['no_downgrades']
                    or sha(read('ami-baseline-simulation.log')) != baseline['simulation_log_sha256']
                    or re.search(rb'^Remv |will be DOWNGRADED', read('ami-baseline-simulation.log'), re.M)):
                raise ValueError('AMI baseline/simulation differs from verified collection')
            capture = collector.resolve().parents[2] / 'terraform/checks/ami-package-baseline/capture-packages.sh'
            if identity['user_data_sha256'] != sha(capture.read_bytes()):
                raise ValueError('Baseline capture code differs')
            for name in allowed_outside:
                logical = name.split('/')[-1]
                if archive.read(name) != read(logical):
                    raise ValueError('Duplicated baseline metadata differs')
        if lock['inputs_sha256'] != sha(cfg_bytes) or lock['collector_sha256'] != sha(collector.read_bytes()):
            raise ValueError('Input or collector differs from reviewed local implementation')
        if not lock['builder_installed_state_ignored'] or lock['packages_installed'] or lock['aws_actions']:
            raise ValueError('Unexpected collector execution scope')
        for key in ['architecture', 'foundation_ami', 'pgdg_key_sha256']:
            if lock[key] != cfg[key]:
                raise ValueError('Unexpected platform or repository identity')
        if lock['signing_key_fingerprint'] != cfg['pgdg_key_fingerprint']:
            raise ValueError('Unexpected signing identity')
        if lock['os']['ID'].strip('"') != cfg['os'] or lock['os']['VERSION_ID'].strip('"') != cfg['version']:
            raise ValueError('Unexpected builder OS')
        logs = {}
        for i, command in enumerate(lock['commands']):
            if command['log'] != 'apt-' + str(i) + '.log' or command['exit_code'] != 0:
                raise ValueError('Missing or failed collector command')
            data = read(command['log'])
            if sha(data) != command['sha256']:
                raise ValueError('APT log changed')
            logs[command['log']] = data.decode()
        if len(logs) + 1 + len(extra) != len(names):
            raise ValueError('Unbound artifact member')
        packages = lock['packages']
        by_name = {row['package']: row for row in packages}
        if len(by_name) != len(packages) or not set(cfg['packages']) <= set(by_name):
            raise ValueError('Duplicate selected package or missing requested root')
        if len(lock['commands']) != len(packages) + 3:
            raise ValueError('Unexpected package/command coverage')
        providers = {}
        metadata = {}
        for command, row in zip(lock['commands'][3:], packages):
            matches = [fields(block) for block in logs[command['log']].split('\n\n')]
            matches = [m for m in matches if m.get('Package') == row['package'] and m.get('Version') == row['version'] and m.get('Architecture') == row['architecture']]
            if not matches or {m.get('SHA256') for m in matches} != {row['sha256']}:
                raise ValueError('Package metadata digest mismatch')
            if row['architecture'] not in ['all', cfg['architecture']] or not re.fullmatch('[0-9a-f]{64}', row['sha256']):
                raise ValueError('Unexpected architecture/digest')
            if any(m.get('Depends', '') != row['dependencies'] or m.get('Pre-Depends', '') != row['pre_dependencies'] or int(m['Size']) != row['bytes'] for m in matches):
                raise ValueError('Dependency metadata/size mismatch')
            if len({(m.get('Provides', ''), m.get('Multi-Arch', '')) for m in matches}) != 1:
                raise ValueError('Ambiguous provider metadata')
            metadata[row['package']] = matches[0]
            for term in filter(None, map(str.strip, matches[0].get('Provides', '').split(','))):
                match = re.fullmatch(r'([a-z0-9][a-z0-9+.-]*)(?:\s*\(=\s*([^()]+)\))?', term)
                if not match:
                    raise ValueError('Unsupported Provides syntax')
                providers.setdefault(match[1], []).append({'package': row['package'],
                    'version': row['version'], 'provided_name': match[1], 'provided_version': match[2]})
        # APT print-uris records the exact selected package locations. MD5 from
        # that display is not used for trust; authenticated SHA-256 is above.
        uris = [shlex.split(line) for line in logs['apt-1.log'].splitlines() if line.startswith("'https://")]
        if {row['filename'] for row in packages} != {row[1] for row in uris} or len(uris) != len(packages):
            raise ValueError('Download URI set differs from selected packages')
        dependency_checks = []
        for row in packages:
            for kind in ['dependencies', 'pre_dependencies']:
                for clause in filter(None, map(str.strip, row[kind].split(','))):
                    alternatives = clause.split('|')
                    selected = []
                    for term in alternatives:
                        match = re.fullmatch(r'\s*([a-z0-9][a-z0-9+.-]*)(?::(any|native|amd64))?\s*(?:\((<<|<=|=|>=|>>)\s*([^()]+)\))?\s*', term)
                        if not match:
                            raise ValueError('Unsupported dependency syntax: ' + clause)
                        if match[1] in by_name:
                            if match[2] == 'any' and metadata[match[1]].get('Multi-Arch') not in ['allowed', 'foreign']:
                                raise ValueError('Unsatisfied Multi-Arch qualifier')
                            selected.append({'package': match[1], 'version': by_name[match[1]]['version'],
                                             'qualifier': match[2], 'operator': match[3], 'required_version': match[4]})
                        if not match[2]:
                            for provider in providers.get(match[1], []):
                                if not match[3] or provider['provided_version'] is not None:
                                    selected.append(dict(provider, operator=match[3], required_version=match[4]))
                    if not selected:
                        raise ValueError('Missing dependency alternative: ' + row['package'] + ': ' + clause)
                    dependency_checks.append({'package': row['package'], 'kind': kind, 'clause': clause,
                                              'selected_candidates': selected})
        return {'schema_version': 1, 'status': 'reviewed_linux_candidate',
                'artifact_sha256': sha(raw), 'os_package_lock_sha256': sha(lock_bytes),
                'inputs_sha256': sha(cfg_bytes), 'collector_sha256': sha(collector.read_bytes()),
                'packages': len(packages), 'requested_roots': cfg['packages'],
                'verified_command_logs': len(logs), 'declared_dependency_checks': dependency_checks,
                'version_constraints_solved_by': 'Linux APT resolver from empty dpkg status; not independently reimplemented offline',
                'closure_scope': 'Depends/Pre-Depends for requested roots, without Recommends; base OS, bootstrap tools and RKE2 remain separate',
                'repository_signature_validation': 'Executed by APT in the approved run; signed index hashes retained, signed index bytes not in artifact',
                'payload_bytes_reverified_locally': False, 'packages_installed': False,
                'ami_runtime_validated': False, 'ami_package_simulation_validated': bool(extra),
                'ami_baseline_status_sha256': lock.get('ami_baseline', {}).get('status_sha256'),
                'complete_foundation_lock': False,
                'deployment_groups_enabled': [], 'reviewer_sha256': sha(Path(__file__).read_bytes())}, lock_bytes


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['artifact', 'inputs', 'collector', 'output', 'lock-output']:
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--artifact-sha256', required=True)
    a = p.parse_args()
    result, lock = review(a.artifact, a.artifact_sha256, a.inputs, a.collector)
    a.lock_output.write_bytes(lock)
    a.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: result[key] for key in ['status', 'packages', 'verified_command_logs', 'complete_foundation_lock']}))


if __name__ == '__main__':
    main()

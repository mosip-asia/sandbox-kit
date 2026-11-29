#!/usr/bin/env python3
"""Collect an authenticated Ubuntu/PGDG package closure without installing it.

Linux-only check for a reviewed ephemeral builder. Uses isolated APT state and an
empty dpkg database so the builder's installed packages do not hide dependencies.
No AWS calls, WireGuard connection or credentials are used. Output remains a
candidate package lock until review; it does not enable any deployment group.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
from urllib.parse import unquote
import urllib.request


def fields(text):
    result = {}
    for line in text.splitlines():
        if line and not line[0].isspace() and ': ' in line:
            key, value = line.split(': ', 1)
            result[key] = value
    return result


def reviewed_locator(url):
    """True for an HTTPS package locator on a reviewed host. The dated Ubuntu snapshot is accepted only under
    /ubuntu/<UTC timestamp>/pool/, so a locator cannot point at an arbitrary snapshot path."""
    if '..' in unquote(url.path).split('/'):
        return False
    if url.hostname == 'snapshot.ubuntu.com':
        return re.fullmatch(r'/ubuntu/[0-9]{8}T[0-9]{6}Z/pool/.+', unquote(url.path)) is not None
    return url.hostname in ['archive.ubuntu.com', 'security.ubuntu.com', 'apt.postgresql.org']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--inputs', type=Path, required=True)
    p.add_argument('--work', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--baseline-directory', type=Path, help='Verified pinned-AMI dependency status and identity metadata')
    a = p.parse_args()
    cfg = json.loads(a.inputs.read_text())
    assert platform.system() == 'Linux' and platform.machine() == 'x86_64', 'Use an approved Ubuntu AMD64 builder'
    release = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
    assert release['ID'].strip('"') == cfg['os'] and release['VERSION_ID'].strip('"') == cfg['version']
    assert cfg['codename'] == 'noble' and cfg['architecture'] == 'amd64'
    work = a.work.resolve()
    work.mkdir(parents=True, exist_ok=False, mode=0o700)
    a.output.mkdir(parents=True, exist_ok=True)
    for name in ['state', 'lists', 'lists/partial', 'archives', 'archives/partial', 'gnupg']:
        (work / name).mkdir(mode=0o700, exist_ok=True)
    status = work / 'state/status'
    status.write_text('')
    key = work / 'pgdg.asc'
    with urllib.request.urlopen(cfg['pgdg_key_url'], timeout=30) as response:
        key.write_bytes(response.read())
    sha = lambda f: hashlib.sha256(Path(f).read_bytes()).hexdigest()
    assert sha(key) == cfg['pgdg_key_sha256'], 'Repository key bytes changed; require review'
    public = subprocess.check_output(['gpg', '--homedir', str(work/'gnupg'), '--batch', '--with-colons', '--show-keys', str(key)], stderr=subprocess.PIPE, text=True)
    fingerprints = [line.split(':')[9] for line in public.splitlines() if line.startswith('fpr:')]
    assert fingerprints == [cfg['pgdg_key_fingerprint']], 'Repository signing identity differs'
    ubuntu_key = Path('/usr/share/keyrings/ubuntu-archive-keyring.gpg')
    assert ubuntu_key.is_file()
    sources = work / 'sources.list'
    # The pinned AMI's package state is the Ubuntu archive at its build time, so the Ubuntu pockets come from the
    # dated snapshot named in the inputs. PGDG is not frozen by that snapshot and stays on its live repository.
    snapshot = cfg.get('ubuntu_snapshot')
    if snapshot is not None and not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z', snapshot):
        raise ValueError('ubuntu_snapshot must be a UTC timestamp such as 20261004T104631Z')
    ubuntu_main = ubuntu_updates = f'https://snapshot.ubuntu.com/ubuntu/{snapshot}' if snapshot else 'https://archive.ubuntu.com/ubuntu'
    ubuntu_security = ubuntu_main if snapshot else 'https://security.ubuntu.com/ubuntu'
    sources.write_text(f'''deb [arch=amd64 signed-by={ubuntu_key}] {ubuntu_main} noble main universe
deb [arch=amd64 signed-by={ubuntu_key}] {ubuntu_updates} noble-updates main universe
deb [arch=amd64 signed-by={ubuntu_key}] {ubuntu_security} noble-security main universe
deb [arch=amd64 signed-by={key}] https://apt.postgresql.org/pub/repos/apt noble-pgdg main
''')
    config = work / 'apt.conf'
    options = {'Dir::Etc::main': '/dev/null', 'Dir::Etc::parts': str(work/'no-config-parts'),
               'Dir::Etc::sourcelist': str(sources), 'Dir::Etc::sourceparts': str(work/'no-source-parts'),
               'Dir::Etc::netrc': str(work/'no-auth.conf'), 'Dir::Etc::netrcparts': str(work/'no-auth-parts'),
               'Dir::State': str(work/'state'), 'Dir::State::status': str(status),
               'Dir::State::lists': str(work/'lists'), 'Dir::Cache::archives': str(work/'archives')}
    config.write_text(''.join(k + ' ' + json.dumps(v) + ';\n' for k, v in options.items()) +
                      'Acquire::AllowInsecureRepositories "false";\nAPT::Get::AllowUnauthenticated "false";\n')
    env = dict(os.environ, APT_CONFIG=str(config), LC_ALL='C')
    commands = []

    def apt(tool, *args):
        command = [tool, '-c', str(config)] + list(args)
        r = subprocess.run(command, env=env, capture_output=True, text=True, timeout=600)
        log = a.output / ('apt-' + str(len(commands)) + '.log')
        log.write_text(r.stdout + r.stderr)
        commands.append({'command': command, 'exit_code': r.returncode, 'log': log.name, 'sha256': sha(log)})
        if r.returncode:
            raise RuntimeError('Isolated APT operation failed; inspect its public-repository log')
        return r.stdout

    apt('apt-get', 'update', '--error-on=any')
    apt('apt-get', '--assume-yes', '--no-install-recommends', '--download-only', '--print-uris', 'install', *cfg['packages'])
    apt('apt-get', '--assume-yes', '--no-install-recommends', '--download-only', 'install', *cfg['packages'])
    packages = []
    for deb in sorted((work/'archives').glob('*.deb')):
        control = fields(subprocess.check_output(['dpkg-deb', '--field', str(deb)], text=True))
        name, version, arch = (control[k] for k in ['Package', 'Version', 'Architecture'])
        metadata = apt('apt-cache', 'show', name + '=' + version)
        matches = [fields(block) for block in metadata.split('\n\n')]
        matches = [m for m in matches if m.get('Package') == name and m.get('Version') == version and m.get('Architecture') == arch]
        digests = {m['SHA256'] for m in matches if 'SHA256' in m}
        assert digests == {sha(deb)}, 'Downloaded bytes differ from authenticated package index'
        packages.append({'package': name, 'version': version, 'architecture': arch, 'filename': deb.name,
                         'sha256': sha(deb), 'bytes': deb.stat().st_size,
                         'dependencies': control.get('Depends', ''), 'pre_dependencies': control.get('Pre-Depends', ''),
                         'authenticated_index_paths': sorted({m['Filename'] for m in matches if 'Filename' in m})})
    assert packages and set(cfg['packages']) <= {p['package'] for p in packages}
    result = {'schema_version': 1, 'status': 'collected_candidate_not_deployment_accepted',
              'inputs_sha256': sha(a.inputs), 'foundation_ami': cfg['foundation_ami'], 'ubuntu_snapshot': cfg.get('ubuntu_snapshot'),
              'os': release, 'architecture': cfg['architecture'], 'builder_installed_state_ignored': True,
              'packages': packages, 'signing_key_fingerprint': fingerprints[0], 'pgdg_key_sha256': sha(key),
              'ubuntu_archive_keyring_sha256': sha(ubuntu_key),
              'repository_inrelease_hashes': {f.name: sha(f) for f in (work/'lists').glob('*InRelease')},
              'commands': commands, 'packages_installed': False, 'aws_actions': False,
              'ami_runtime_validated': False, 'complete_foundation_lock': False,
              'collector_sha256': sha(Path(__file__))}
    if a.baseline_directory:
        baseline = a.baseline_directory / 'ami-baseline.status'
        identity = json.loads((a.baseline_directory / 'ami-baseline.json').read_text())
        if (identity['ami'] != cfg['foundation_ami'] or sha(baseline) != identity['status_sha256']
                or identity['architecture'] != cfg['architecture'] or identity['packages_installed']):
            raise ValueError('Baseline identity/status differs from reviewed AMI')
        baseline_work = work / 'baseline-simulation'
        baseline_work.mkdir()
        (baseline_work / 'status').write_bytes(baseline.read_bytes())
        for name in ['lists/partial', 'archives/partial', 'state', 'empty-sources', 'empty-config']:
            (baseline_work / name).mkdir(parents=True, exist_ok=True)
        (baseline_work / 'sources.list').write_text('')
        isolated = dict(options, **{'Dir::State': str(baseline_work / 'state'),
            'Dir::State::status': str(baseline_work / 'status'), 'Dir::State::lists': str(baseline_work / 'lists'),
            'Dir::Cache::archives': str(baseline_work / 'archives'),
            'Dir::Etc::sourcelist': str(baseline_work / 'sources.list'),
            'Dir::Etc::sourceparts': str(baseline_work / 'empty-sources')})
        config_path = baseline_work / 'apt.conf'
        config_path.write_text(''.join(k + ' ' + json.dumps(v) + ';\n' for k, v in isolated.items()))
        command = ['apt-get', '-c', str(config_path), '--simulate', '--no-download', '--no-remove',
                   '--no-install-recommends', 'install'] + [str(deb) for deb in sorted((work/'archives').glob('*.deb'))]
        simulation = subprocess.run(command, capture_output=True, text=True,
            env=dict(os.environ, APT_CONFIG=str(config_path), LC_ALL='C'), timeout=180)
        log = a.output / 'ami-baseline-simulation.log'
        log.write_text(simulation.stdout + simulation.stderr)
        if (simulation.returncode or re.search(r'^Remv |will be DOWNGRADED', simulation.stdout, re.M)):
            raise RuntimeError('Frozen packages do not preserve the pinned AMI baseline; no installation performed')
        (a.output/'ami-baseline.status').write_bytes(baseline.read_bytes())
        (a.output/'ami-baseline.json').write_bytes((a.baseline_directory/'ami-baseline.json').read_bytes())
        result['ami_baseline'] = dict(identity, no_removals=True, no_downgrades=True,
            simulation_log_sha256=sha(log), status_file='ami-baseline.status', metadata_file='ami-baseline.json')
        result['ami_package_simulation_validated'] = True
    (a.output/'os-package-lock.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'downloaded_and_verified_packages': len(packages), 'packages_installed': False,
                      'complete_foundation_lock': False}))


if __name__ == '__main__':
    main()

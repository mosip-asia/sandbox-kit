#!/usr/bin/env python3
"""Linux frozen-package replay: verify bytes/control and simulate local DEBs only.

No repository update, version selection, installation, package script, AWS or
WireGuard. APT uses an empty installed-state database and no remote repositories.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
from urllib.parse import unquote, urlparse

from collect_os_packages import fields, reviewed_locator


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'payloads', 'work', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    sha = lambda raw: hashlib.sha256(raw).hexdigest()
    raw = args.lock.read_bytes()
    lock = json.loads(raw)
    payloads = json.loads(args.payloads.read_bytes())
    assert payloads['schema_version'] == 1 and payloads['os_package_lock_sha256'] == sha(raw)
    assert platform.system() == 'Linux' and platform.machine() == 'x86_64'
    release = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
    assert release['ID'].strip('"') == 'ubuntu' and release['VERSION_ID'].strip('"') == '24.04'
    assert lock['architecture'] == 'amd64' and not lock['packages_installed'] and not lock['aws_actions']
    expected = {row['package']: row for row in lock['packages']}
    assert len(expected) == len(lock['packages']) == len(payloads['packages'])
    args.work.mkdir(parents=True, exist_ok=False, mode=0o700)
    args.output.mkdir(parents=True, exist_ok=True)
    packages = args.work.resolve() / 'packages'
    packages.mkdir(mode=0o700)

    def acquire(row):
        assert {key: row[key] for key in expected[row['package']]} == expected[row['package']]
        assert re.fullmatch('[0-9a-f]{64}', row['sha256']) and row['cache_filename'] == row['sha256'] + '.deb'
        url = urlparse(row['url'])
        assert url.scheme == 'https' and reviewed_locator(url)
        assert not any([url.username, url.password, url.port, url.query, url.fragment])
        assert any(unquote(url.path).endswith('/' + path) for path in row['authenticated_index_paths'])
        target = packages / row['cache_filename']
        subprocess.run(['curl', '--disable', '--fail', '--silent', '--show-error', '--proto', '=https',
                        '--connect-timeout', '10', '--max-time', '120', '--max-filesize', str(row['bytes']),
                        '--output', str(target), row['url']], check=True, capture_output=True)
        data = target.read_bytes()
        assert len(data) == row['bytes'] and sha(data) == row['sha256']
        control = fields(subprocess.check_output(['dpkg-deb', '--field', str(target)], text=True))
        for key, field in [('Package', 'package'), ('Version', 'version'), ('Architecture', 'architecture'),
                           ('Depends', 'dependencies'), ('Pre-Depends', 'pre_dependencies')]:
            assert control.get(key, '') == row[field], 'Debian control differs: ' + row['package'] + ':' + key
        return {'package': row['package'], 'version': row['version'], 'sha256': row['sha256'],
                'bytes': row['bytes'], 'control_sha256': sha(json.dumps(control, sort_keys=True).encode()),
                'control': control, 'file': str(target)}

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(acquire, payloads['packages']))
    assert {row['package'] for row in results} == set(expected)
    work = args.work.resolve()
    for name in ['lists/partial', 'archives/partial', 'state']:
        (work / name).mkdir(parents=True, mode=0o700)
    (work / 'status').write_text('')
    (work / 'sources.list').write_text('')
    options = {'Dir::Etc::main': '/dev/null', 'Dir::Etc::parts': str(work / 'no-config'),
               'Dir::Etc::sourcelist': str(work / 'sources.list'), 'Dir::Etc::sourceparts': str(work / 'no-sources'),
               'Dir::Etc::netrc': str(work / 'no-auth'), 'Dir::Etc::netrcparts': str(work / 'no-auth-parts'),
               'Dir::State': str(work / 'state'), 'Dir::State::status': str(work / 'status'),
               'Dir::State::lists': str(work / 'lists'), 'Dir::Cache::archives': str(work / 'archives')}
    config = work / 'apt.conf'
    config.write_text(''.join(key + ' ' + json.dumps(value) + ';\n' for key, value in options.items()))
    command = ['apt-get', '-c', str(config), '--simulate', '--no-install-recommends', '--no-download',
               'install'] + [row['file'] for row in results]
    run = subprocess.run(command, capture_output=True, env=dict(os.environ, APT_CONFIG=str(config), LC_ALL='C'), timeout=120)
    log = run.stdout + run.stderr
    (args.output / 'apt-frozen-simulation.log').write_bytes(log)
    assert run.returncode == 0, 'Frozen local-file simulation failed; inspect metadata log'
    selected = dict(re.findall(r'^Inst ([a-z0-9+.-]+)(?::amd64)? \(([^\s)]+)', run.stdout.decode(), re.M))
    assert selected == {row['package']: row['version'] for row in results}, 'Simulation selected a different closure'
    assert not re.search(rb'^Remv ', run.stdout, re.M)
    for row in results:
        row.pop('control')
        row.pop('file')
    report = {'schema_version': 1, 'all_passed': True, 'packages': results,
              'lock_sha256': sha(raw), 'payload_manifest_sha256': sha(args.payloads.read_bytes()),
              'checker_sha256': sha(Path(__file__).read_bytes()), 'apt_log_sha256': sha(log),
              'apt_version': subprocess.check_output(['apt-get', '--version'], text=True).splitlines()[0],
              'dpkg_version': subprocess.check_output(['dpkg-deb', '--version'], text=True).splitlines()[0],
              'simulation_selected_packages': selected, 'empty_installed_state': True,
              'remote_apt_repositories': [], 'packages_installed': False, 'aws_actions': False,
              'automatic_retries': 0, 'ami_runtime_validated': False, 'deployment_groups_enabled': []}
    (args.output / 'frozen-os-replay.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'all_passed': True, 'packages': len(results), 'packages_installed': False}))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Checks shared by public GitHub CI and the local pre-push guard."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

TERRAFORM_VERSION = '1.16.0'
GITLEAKS_VERSION = '8.21.2'
LOCKS = ('upstream-lock.json', 'terraform/esignet-lock.json',
         'terraform/upstream/observation-artifacts.json')


def install_gitleaks(destination):
    systems = {'Darwin': 'darwin', 'Linux': 'linux'}
    machines = {'arm64': 'arm64', 'aarch64': 'arm64', 'x86_64': 'x64', 'AMD64': 'x64'}
    system, machine = systems.get(platform.system()), machines.get(platform.machine())
    if not system or not machine:
        raise RuntimeError('Unsupported platform for the pinned Gitleaks download')
    archive = 'gitleaks_%s_%s_%s.tar.gz' % (GITLEAKS_VERSION, system, machine)
    base = 'https://github.com/gitleaks/gitleaks/releases/download/v' + GITLEAKS_VERSION + '/'
    with urllib.request.urlopen(base + 'gitleaks_' + GITLEAKS_VERSION + '_checksums.txt', timeout=60) as response:
        rows = response.read().decode().splitlines()
    expected = next(row.split()[0] for row in rows if row.split()[-1] == archive)
    with urllib.request.urlopen(base + archive, timeout=120) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != expected:
        raise RuntimeError('Gitleaks archive checksum mismatch')
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='gitleaks-install-') as directory:
        package = Path(directory) / archive
        package.write_bytes(data)
        with tarfile.open(package) as bundle:
            member = bundle.getmember('gitleaks')
            if not member.isfile():
                raise RuntimeError('Gitleaks archive has no regular binary')
            with bundle.extractfile(member) as stream:
                binary = stream.read()
        temporary = destination / 'gitleaks.partial'
        temporary.write_bytes(binary)
        temporary.chmod(0o755)
        os.replace(temporary, destination / 'gitleaks')
    print('Installed checksum-verified Gitleaks ' + GITLEAKS_VERSION)


def report(level, message, title=None):
    if os.environ.get('GITHUB_ACTIONS'):
        escaped = message.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
        properties = ' title=' + title if title else ''
        print('::' + level + properties + '::' + escaped, flush=True)
    else:
        print(level.upper() + ': ' + (title + ': ' if title else '') + message, flush=True)


def secret_scan(root, revision):
    # Resolve to a commit ID before passing it to git log through Gitleaks.
    sha = run(['git', 'rev-parse', '--verify', '--end-of-options', revision + '^{commit}'],
              root, capture_output=True, text=True).stdout.strip()
    run(['gitleaks', 'git', '--no-banner', '--redact', '--verbose', '--log-opts=' + sha, '.'], root)


def run(args, root, **kwargs):
    print('+ ' + ' '.join(map(str, args)), flush=True)
    return subprocess.run(list(map(str, args)), cwd=root, check=True, **kwargs)


def require_tools(root, group):
    if group in ('all', 'terraform'):
        result = run(['terraform', 'version', '-json'], root, capture_output=True, text=True)
        if json.loads(result.stdout)['terraform_version'] != TERRAFORM_VERSION:
            raise RuntimeError('Terraform must be exactly ' + TERRAFORM_VERSION)
    if group in ('all', 'secrets'):
        version = run(['gitleaks', 'version'], root, capture_output=True, text=True).stdout.strip()
        if version.lstrip('v') != GITLEAKS_VERSION:
            raise RuntimeError('Gitleaks must be exactly ' + GITLEAKS_VERSION)
        if run(['git', 'rev-parse', '--is-shallow-repository'], root,
               capture_output=True, text=True).stdout.strip() != 'false':
            raise RuntimeError('Secret scanning needs complete Git history; unshallow the checkout first.')
    if group in ('all', 'unit'):
        if sys.version_info < (3, 10):
            raise RuntimeError('Python 3.10 or newer is required.')
        for tool in ('nginx', 'openssl'):
            if not shutil.which(tool):
                raise RuntimeError(tool + ' is required; tests must not silently skip it.')
        with tempfile.TemporaryDirectory(prefix='sandbox-nginx-') as directory:
            folder = Path(directory)
            module = Path('/usr/lib/nginx/modules/ngx_stream_module.so')
            config = folder / 'nginx.conf'
            config.write_text((('load_module ' + str(module) + ';\n') if module.exists() else '') +
                              'error_log stderr;\npid ' + str(folder / 'nginx.pid') + ';\nevents {}\nstream {}\n')
            run(['nginx', '-t', '-p', str(folder) + '/', '-c', config], root)


def prepare(root, cache=None):
    config = root / 'sandbox-kit.config.json'
    config.unlink(missing_ok=True)
    shutil.copyfile(root / 'tests/fixtures/synthetic-kit-config.json', config)
    output = root / 'private/upstream-artifacts'
    command = [sys.executable, root / 'scripts/implementation/fetch_locked_charts.py']
    if cache:
        digest = hashlib.sha256()
        for name in LOCKS:
            digest.update(name.encode())
            digest.update((root / name).read_bytes())
        carried = root / 'terraform/upstream/charts'
        for chart in sorted(carried.glob('*.tgz')):
            digest.update(chart.name.encode())
            digest.update(chart.read_bytes())
        cached = Path(cache) / digest.hexdigest()
        # The downloader rechecks every digest even on a cache hit.
        run(command + ['--output', cached], root)
        output.mkdir(parents=True, exist_ok=True)
        for source in cached.iterdir():
            if source.is_file() and not source.name.endswith('.partial'):
                shutil.copyfile(source, output / source.name)
    else:
        run(command, root)


def terraform_directories(root):
    tracked = run(['git', 'ls-files', '-z', '*.tftest.hcl'], root, capture_output=True).stdout
    return sorted({str(Path(os.fsdecode(name)).parent) for name in tracked.split(b'\0') if name})


def missing_inputs(root, directory):
    refs = set()
    for test in (root / directory).glob('*.tftest.hcl'):
        refs.update(re.findall(r'(?:\.\./)+private/[^"\n]*', test.read_text()))
    return sorted(ref for ref in refs
                  if not (root / directory / ref.split('${', 1)[0]).exists())


def terraform_tests(root):
    failed = skipped = 0
    for directory in terraform_directories(root):
        missing = missing_inputs(root, directory)
        for ref in missing:
            if 'private/upstream-artifacts/' in ref:
                report('error', 'missing locked package: ' + directory + '/' + ref)
                failed += 1
        if missing:
            report('warning', '%s reads %d absent private input(s)' % (directory, len(missing)),
                   title='Terraform tests not run')
            skipped += 1
            continue
        try:
            run(['terraform', '-chdir=' + directory, 'init', '-backend=false', '-input=false'], root)
            run(['terraform', '-chdir=' + directory, 'test'], root)
        except subprocess.CalledProcessError:
            report('error', 'terraform test failed in ' + directory)
            failed += 1
    summary = 'Directories not tested for lack of private inputs: %d' % skipped
    print(summary, flush=True)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as stream:
            stream.write(summary + '\n')
    if failed:
        raise RuntimeError('%d Terraform check(s) failed' % failed)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, help='A throwaway checkout: the unit and terraform groups replace its sandbox-kit.config.json. '
                        'Required for those groups outside GitHub Actions (default: the current directory).')
    parser.add_argument('--group', choices=('all', 'unit', 'terraform', 'secrets'), default='all')
    parser.add_argument('--cache', type=Path)
    parser.add_argument('--revision', default='HEAD', help='Scan only the history reachable from this commit (default: HEAD).')
    parser.add_argument('--install-gitleaks', type=Path, metavar='DIR', help='Install checksum-verified pinned Gitleaks and exit.')
    args = parser.parse_args(argv)
    if args.install_gitleaks is not None:
        install_gitleaks(args.install_gitleaks)
        return 0
    prepares = args.group in ('all', 'unit', 'terraform')
    if prepares and args.root is None and not os.environ.get('GITHUB_ACTIONS'):
        raise RuntimeError('The %s checks replace sandbox-kit.config.json with test values. Run scripts/implementation/run_synthetic_tests.py instead, '
                           'or name a throwaway clone with --root.' % args.group)
    root = (args.root or Path.cwd()).resolve()
    require_tools(root, args.group)
    if prepares:
        prepare(root, args.cache)
    failed = []
    groups = ('unit', 'terraform', 'secrets') if args.group == 'all' else (args.group,)
    for group in groups:
        try:
            if group == 'unit':
                env = os.environ.copy()
                env.pop('GITHUB_ACTIONS', None)
                # Tests run code that writes a run summary. Their made-up results must not reach the real one.
                env.pop('GITHUB_STEP_SUMMARY', None)
                # Tests create disposable Git fixtures. Host signing and hooks must not alter them.
                env['GIT_CONFIG_GLOBAL'] = os.devnull
                env['GIT_CONFIG_NOSYSTEM'] = '1'
                run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests'], root, env=env)
            elif group == 'terraform':
                terraform_tests(root)
            else:
                secret_scan(root, args.revision)
        except (subprocess.CalledProcessError, RuntimeError) as error:
            report('error', 'FAILED %s: %s' % (group, error))
            failed.append(group)
    if failed:
        raise RuntimeError('Checks failed: ' + ', '.join(failed))
    print('Public CI checks passed: ' + ', '.join(groups), flush=True)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, StopIteration, subprocess.CalledProcessError) as error:
        report('error', 'Public CI checks blocked: ' + str(error))
        raise SystemExit(1)

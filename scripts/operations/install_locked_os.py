#!/usr/bin/env python3
"""Install retained exact DEBs without repositories, after explicit review.

Default is byte verification only. Actual AMI installation and reboot/recovery
are step-2.7 checks; a successful collection or simulation does not prove them.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

from foundation_support import check_scope, identity


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stage_archives(packages, payload_directory, archive_directory):
    """Populate APT's archive cache from verified content-addressed payloads."""
    archive_directory = archive_directory.resolve()
    archive_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    (archive_directory / 'partial').mkdir(mode=0o700, exist_ok=True)
    names = set()
    for package in packages:
        name = package['filename']
        if Path(name).name != name or not name.endswith('.deb') or name in names:
            raise ValueError('Unsafe or duplicate APT archive filename')
        names.add(name)
        if package['cache_filename'] != package['sha256'] + '.deb':
            raise ValueError('Payload path is not content-addressed')
        source = payload_directory / package['cache_filename']
        if source.is_symlink() or source.stat().st_size != package['bytes'] or sha(source) != package['sha256']:
            raise ValueError('Package byte verification failed before cache staging')
        target = archive_directory / name
        if target.is_symlink():
            raise ValueError('Linked APT archive target')
        if target.exists():
            if target.stat().st_size != package['bytes'] or sha(target) != package['sha256']:
                raise ValueError('Existing APT archive differs from locked bytes')
        else:
            shutil.copyfile(source, target)
            target.chmod(0o600)
    return archive_directory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--payload-directory', required=True, type=Path)
    parser.add_argument('--instance-id')
    parser.add_argument('--account', help='registered AWS account, passed by the reviewed runner')
    parser.add_argument('--region', help='registered AWS region, passed by the reviewed runner')
    parser.add_argument('--execute-reviewed-install', action='store_true')
    args = parser.parse_args()
    if sha(args.manifest) != args.manifest_sha256:
        raise ValueError('Package manifest digest mismatch')
    manifest = json.loads(args.manifest.read_bytes())
    if manifest['schema_version'] != 1 or not manifest['packages']:
        raise ValueError('Missing package manifest')
    files = []
    for package in manifest['packages']:
        if package['cache_filename'] != package['sha256'] + '.deb':
            raise ValueError('Payload path is not content-addressed')
        file = args.payload_directory / package['cache_filename']
        if file.stat().st_size != package['bytes'] or sha(file) != package['sha256']:
            raise ValueError('Package byte verification failed')
        files.append(str(file.resolve()))
    if not args.execute_reviewed_install:
        print(json.dumps({'packages_verified': len(files), 'installed': False}))
        return
    if os.geteuid() != 0 or not args.instance_id:
        raise ValueError('Root and reviewed instance ID required')
    check_scope(args.account, args.region)
    identity({'account': args.account, 'region': args.region, 'instance_id': args.instance_id})
    release = Path('/etc/os-release').read_text()
    if 'ID=ubuntu\n' not in release or 'VERSION_ID="24.04"' not in release:
        raise ValueError('Unsupported OS')
    if subprocess.check_output(['dpkg', '--print-architecture'], text=True).strip() != 'amd64':
        raise ValueError('Unsupported architecture')
    for package, file in zip(manifest['packages'], files):
        actual = subprocess.check_output(['dpkg-deb', '--show', '--showformat=${Package}\t${Version}\t${Architecture}', file], text=True)
        if actual != '\t'.join(package[key] for key in ['package', 'version', 'architecture']):
            raise ValueError('DEB control metadata differs from reviewed manifest')
    # PostgreSQL must first be created on its independently mounted data volume.
    directory = Path('/etc/postgresql-common')
    directory.mkdir(exist_ok=True)
    config = directory / 'createcluster.conf'
    text = config.read_text() if config.exists() else ''
    marker = "create_main_cluster = false # kit-foundation"
    if marker not in text.splitlines():
        config.write_text(text.rstrip() + '\n' + marker + '\n')
    archives = stage_archives(manifest['packages'], args.payload_directory, Path('/var/cache/sandbox-kit/apt-archives'))
    command = ['apt-get', '--no-download', '--no-remove', '--no-install-recommends', '-o', 'Dir::Cache::archives=' + str(archives) + '/',
               '-o', 'Dir::Etc::sourcelist=/dev/null',
               '-o', 'Dir::Etc::sourceparts=-', '-o', 'Acquire::Retries=0', 'install'] + files
    # Simulate against the actual AMI state, with no remote sources. Do not add
    # allow-downgrades/allow-remove-essential to force an incompatible AMI through.
    subprocess.run(command[:1] + ['--simulate'] + command[1:], check=True)
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='a')
    subprocess.run(command[:1] + ['-y', '-o', 'Dpkg::Options::=--force-confold'] + command[1:], env=env, check=True)
    for package in manifest['packages']:
        actual = subprocess.check_output(['dpkg-query', '-W', '-f=${Version}\t${Architecture}\t${db:Status-Status}', package['package']], text=True)
        if actual != package['version'] + '\t' + package['architecture'] + '\tinstalled':
            raise ValueError('Installed package assertion failed')
    print(json.dumps({'packages_verified': len(files), 'installed': True, 'remote_repositories_used': False}))


if __name__ == '__main__':
    main()

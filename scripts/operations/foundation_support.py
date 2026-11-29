#!/usr/bin/env python3
"""Convergent small-foundation NFS/PostgreSQL setup, after locked OS installation.

Does not install packages, fetch code, deploy applications or rotate credentials.
Execution requires an explicit reviewed config and IMDS identity match. Formatting
requires a separately enumerated newly created EBS volume, with no signatures.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
import urllib.request


MOUNTS = {'nfs': '/srv/nfs', 'postgres': '/srv/postgres', 'activemq': '/srv/activemq'}


def command(*args, input=None, ok=(0,)):
    result = subprocess.run(args, input=input, text=True, capture_output=True)
    if result.returncode not in ok:
        # Never echo SQL/passwords or arbitrary command output to Actions logs.
        raise RuntimeError(f'{args[0]} failed with exit {result.returncode}')
    return result


def check_scope(account, region):
    """Host-side scripts get the registered account and region from the reviewed runner, which reads
    sandbox-kit.config.json. The host cannot read that file, so it checks the shape here and then
    proves the values against the instance's own identity document (see identity())."""
    if not re.fullmatch(r'[0-9]{12}', account or '') or not re.fullmatch(r'[a-z]{2}-[a-z]+-[0-9]', region or ''):
        raise ValueError('Registered 12-digit account and AWS region required')


# Support-disk layouts the host will initialise: NFS and PostgreSQL, plus ActiveMQ for the reference environment.
SUPPORT_LAYOUTS = ({'nfs', 'postgres'}, {'nfs', 'postgres', 'activemq'})


def validate(config):
    if set(config) != {'account', 'region', 'instance_id', 'domain', 'volumes', 'initialize_volume_ids', 'client_cidrs', 'nfs_uid', 'nfs_gid', 'nfs_mode', 'node_private_ip'}:
        raise ValueError('Unexpected support configuration fields')
    check_scope(config['account'], config['region'])
    if not re.fullmatch(r'i-[0-9a-f]{17}', config['instance_id']):
        raise ValueError('Concrete instance ID required')
    if not re.fullmatch(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+', config['domain']) or len(config['domain']) > 253:
        raise ValueError('A DNS domain is required for the support export')
    if set(config['volumes']) not in SUPPORT_LAYOUTS:
        raise ValueError('Support disks differ from the reviewed environment layout')
    volumes = list(config['volumes'].values())
    if len(set(volumes)) != len(config['volumes']) or not all(re.fullmatch(r'vol-[0-9a-f]{17}', v) for v in volumes):
        raise ValueError('Distinct concrete EBS volume IDs required')
    if not set(config['initialize_volume_ids']).issubset(set(volumes)):
        raise ValueError('Initialization is restricted to declared data volumes')
    private = [ipaddress.ip_network(cidr) for cidr in ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']]
    clients = [ipaddress.ip_network(cidr) for cidr in config['client_cidrs']]
    if not clients or any(net.version != 4 or not any(net.subnet_of(parent) for parent in private) for net in clients):
        raise ValueError('Explicit private client networks required')
    node = ipaddress.ip_address(config['node_private_ip'])
    if node.version != 4 or not any(node in net for net in clients):
        raise ValueError('NGINX upstream must be a node in the declared private client networks')
    if any(type(config[key]) is not int or config[key] < 1 for key in ['nfs_uid', 'nfs_gid']):
        raise ValueError('Explicit positive NFS UID/GID required')
    if not re.fullmatch(r'0[0-7]{3}', config['nfs_mode']):
        raise ValueError('Explicit NFS directory mode required')


def identity(config):
    url = 'http://169.254.169.254/latest/'
    # Never use a workstation HTTP proxy for instance identity.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(url + 'api/token', method='PUT', headers={'X-aws-ec2-metadata-token-ttl-seconds': '60'})
    with opener.open(request, timeout=5) as response:
        token = response.read().decode()
    request = urllib.request.Request(url + 'dynamic/instance-identity/document', headers={'X-aws-ec2-metadata-token': token})
    with opener.open(request, timeout=5) as response:
        actual = json.load(response)
    if (actual['accountId'], actual['region'], actual['instanceId']) != (config['account'], config['region'], config['instance_id']):
        raise ValueError('Instance identity mismatch; no changes made')
    if config.get('private_ip') and config['private_ip'] != actual['privateIp']:
        raise ValueError('Node IP differs from instance identity; no changes made')


def mount_volume(volume, target, initialize):
    deadline = time.monotonic() + 300
    device = None
    while time.monotonic() < deadline:
        rows = command('lsblk', '-dn', '-o', 'PATH,SERIAL').stdout.splitlines()
        matches = [row.split()[0] for row in rows if len(row.split()) == 2 and row.split()[1].replace('-', '') == volume.replace('-', '')]
        if len(matches) == 1:
            device = matches[0]
            break
        time.sleep(2)
    if not device:
        raise ValueError('Expected EBS serial was not uniquely found')
    if command('lsblk', '-nr', '-o', 'TYPE', device).stdout.split() != ['disk']:
        raise ValueError('Partitioned or unexpected device refused')
    existing = command('findmnt', '-rn', '-S', device, '-o', 'TARGET', ok=(0, 1)).stdout.splitlines()
    if any(path != target for path in existing):
        raise ValueError('Device already backs another mount; refused')
    fs = command('blkid', '-o', 'value', '-s', 'TYPE', device, ok=(0, 2)).stdout.strip()
    if not fs:
        if volume not in initialize or command('wipefs', '-n', '--noheadings', device).stdout.strip():
            raise ValueError('Unsigned initialization or existing signature; refused')
        command('mkfs.ext4', '-q', device)
    elif fs != 'ext4':
        raise ValueError('Unexpected filesystem; never reformatted')
    uuid = command('blkid', '-o', 'value', '-s', 'UUID', device).stdout.strip()
    if not re.fullmatch(r'[0-9a-f-]{36}', uuid):
        raise ValueError('Invalid filesystem UUID')
    mounted = command('findmnt', '-rn', '-M', target, '-o', 'UUID', ok=(0, 1)).stdout.strip()
    if mounted and mounted != uuid:
        raise ValueError('Mount point belongs to another volume; refused before editing fstab')
    Path(target).mkdir(parents=True, exist_ok=True)
    marker = '# kit-foundation:' + target
    fstab = Path('/etc/fstab')
    lines = [line for line in fstab.read_text().splitlines() if not line.endswith(marker)]
    if any(line.split()[1] == target for line in lines if line.strip() and not line.lstrip().startswith('#') and len(line.split()) > 1):
        raise ValueError('Another owner already configured this mount')
    lines.append(f'UUID={uuid} {target} ext4 defaults 0 2 {marker}')
    fstab.write_text('\n'.join(lines) + '\n')
    mounted = command('findmnt', '-rn', '-M', target, '-o', 'UUID', ok=(0, 1)).stdout.strip()
    if not mounted:
        command('mount', target)
        mounted = command('findmnt', '-rn', '-M', target, '-o', 'UUID').stdout.strip()
    if mounted != uuid:
        raise ValueError('Wrong mounted volume; no service setup allowed')
    return uuid


def configure_postgres_settings(data):
    settings = Path('/etc/postgresql/15/main/conf.d/kit.conf')
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.parent.chmod(0o755)
    # MOSIP runs many services, each with its own JDBC connection pool. The
    # PostgreSQL default of 100 slots is insufficient for the reference lab.
    settings.write_text("port = 5433\nlisten_addresses = '*'\nmax_connections = 1000\npassword_encryption = 'scram-sha-256'\ndata_directory = '" + data + "'\n")
    settings.chmod(0o644)
    command('pg_conftool', '15', 'main', 'set', 'include_dir', 'conf.d')


def support(config):
    mounts = {role: mount_volume(volume, MOUNTS[role], config['initialize_volume_ids']) for role, volume in config['volumes'].items()}
    # Mounts precede any data writes. Existing files are never recursively chmod/chowned.
    exports = []
    directories = [('nfs', '/srv/nfs/mosip/' + config['domain'])]
    if 'activemq' in config['volumes']:
        directories.append(('activemq', '/srv/activemq'))
    for role, directory in directories:
        path = Path(directory)
        new = not path.exists()
        path.mkdir(parents=True, exist_ok=True)
        if new or role == 'activemq':
            os.chown(path, config['nfs_uid'], config['nfs_gid'])
            os.chmod(path, int(config['nfs_mode'], 8))
        # Native MOSIP stateful charts initialize volume ownership as container root.
        # Preserve the private client allowlist while matching upstream NFS semantics.
        clients = ' '.join(cidr + '(rw,sync,no_subtree_check,no_root_squash)' for cidr in config['client_cidrs'])
        exports.append(directory + ' ' + clients)
    Path('/etc/exports.d').mkdir(exist_ok=True)
    Path('/etc/exports.d/sandboxkit.exports').write_text('\n'.join(exports) + '\n')
    dropin = Path('/etc/systemd/system/nfs-server.service.d')
    dropin.mkdir(parents=True, exist_ok=True)
    (dropin / 'mounts.conf').write_text('[Unit]\nRequiresMountsFor=/srv/nfs' + (' /srv/activemq' if 'activemq' in config['volumes'] else '') + '\n')
    command('systemctl', 'daemon-reload')
    command('systemctl', 'enable', '--now', 'nfs-server')
    command('exportfs', '-ra')
    data = '/srv/postgres/postgresql/15/main'
    if not Path('/etc/postgresql/15/main/postgresql.conf').exists():
        if Path(data).exists() and any(Path(data).iterdir()):
            raise ValueError('Existing PostgreSQL data without its retained config requires reviewed recovery')
        command('pg_createcluster', '15', 'main', '--datadir', data, '--port', '5433', '--start-conf', 'auto')
    conf = Path('/etc/postgresql/15/main/postgresql.conf').read_text()
    directory = re.search(r"^\s*data_directory\s*=\s*'([^']+)'", conf, re.M)
    if not directory or directory[1] != data or not Path(data + '/PG_VERSION').exists():
        raise ValueError('Existing cluster does not use the reviewed PostgreSQL data disk')
    configure_postgres_settings(data)
    Path('/etc/postgresql/15/main/pg_hba.conf').write_text('local all postgres peer\nlocal all all peer\n' + ''.join('host all all ' + cidr + ' scram-sha-256\n' for cidr in config['client_cidrs']))
    dropin = Path('/etc/systemd/system/postgresql@15-main.service.d')
    dropin.mkdir(parents=True, exist_ok=True)
    (dropin / 'mounts.conf').write_text('[Unit]\nRequiresMountsFor=/srv/postgres\n')
    private = Path('/var/lib/sandbox-kit')
    private.mkdir(mode=0o700, exist_ok=True)
    password_file = private / 'postgres.password'
    if not password_file.exists():
        with password_file.open('x') as stream:
            os.chmod(password_file, 0o600)
            stream.write(secrets.token_hex(32) + '\n')
    password = password_file.read_text().strip()
    if not re.fullmatch('[0-9a-f]{64}', password) or password_file.stat().st_mode & 0o077:
        raise ValueError('Unexpected or insufficiently protected retained password')
    command('systemctl', 'daemon-reload')
    command('systemctl', 'enable', '--now', 'postgresql@15-main')
    command('pg_ctlcluster', '15', 'main', 'reload')
    command('runuser', '-u', 'postgres', '--', 'psql', '-X', '-p', '5433', '-v', 'ON_ERROR_STOP=1', input="ALTER ROLE postgres PASSWORD '" + password + "';\n")
    actual = command('runuser', '-u', 'postgres', '--', 'psql', '-XAt', '-p', '5433', '-c', 'SHOW data_directory').stdout.strip()
    if actual != data or Path(data + '/PG_VERSION').read_text().strip() != '15':
        raise ValueError('PostgreSQL data directory or major version differs from audit')
    command('systemctl', 'is-active', '--quiet', 'nfs-server', 'postgresql@15-main')
    # Small-test private RKE2 proxy only. Application ingress belongs to 2.8.
    nginx = 'include /etc/nginx/modules-enabled/*.conf;\nworker_processes auto;\nevents {}\nstream {\n'
    for port in [6443, 9345]:
        nginx += f'  server {{ listen {port}; proxy_pass {config["node_private_ip"]}:{port}; }}\n'
    nginx += '}\n'
    candidate = Path('/etc/nginx/kit-candidate.conf')
    candidate.write_text(nginx)
    command('nginx', '-t', '-c', str(candidate))
    candidate.replace('/etc/nginx/nginx.conf')
    command('systemctl', 'enable', '--now', 'nginx')
    command('systemctl', 'reload', 'nginx')
    return {'mount_uuids': mounts, 'postgres_major': 15, 'postgres_port': 5433, 'data_directory': actual, 'password_rotated': False, 'nginx_private_proxy': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--configuration', required=True, type=Path)
    parser.add_argument('--execute-reviewed-bootstrap', action='store_true')
    args = parser.parse_args()
    config = json.loads(args.configuration.read_bytes())
    validate(config)
    if not args.execute_reviewed_bootstrap:
        print(json.dumps({'configuration_valid': True, 'executed': False}))
        return
    if os.geteuid() != 0 or not Path('/etc/os-release').exists():
        raise ValueError('Run as root on the reviewed Ubuntu host')
    os_release = Path('/etc/os-release').read_text()
    if 'ID=ubuntu\n' not in os_release or 'VERSION_ID="24.04"' not in os_release:
        raise ValueError('Only the approved Ubuntu 24.04 foundation is supported')
    os.umask(0o077)
    identity(config)
    print(json.dumps(support(config), sort_keys=True))


if __name__ == '__main__':
    main()

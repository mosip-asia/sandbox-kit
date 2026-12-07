#!/usr/bin/env python3
"""Reviewed SSH bootstrap for the internal hackathon two-host environment."""
import argparse
import datetime
import json
import os
from pathlib import Path
import re
import shlex
import sys
import time

from aws_session import add_auth_arguments, session
from foundation_runner import wait_for_service
from profile_cluster import bootstrap, verify_inventory, assert_ready_node
from profile_host import nginx_configuration
from reference_transport import Transport as ReferenceTransport, ROOT, sha, source_hashes as reference_sources

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import default_selection_environment, selected_public_applications, selection_identity

ENVIRONMENT = DOMAIN = SEL = None


def select_environment(env_id):
    """Bind this module to one registered selection environment from sandbox-kit.config.json."""
    global ENVIRONMENT, DOMAIN, SEL
    SEL = selection_identity(env_id)
    ENVIRONMENT, DOMAIN = env_id, SEL['domain']


if default_selection_environment():  # the usual case: exactly one selection environment is declared
    select_environment(default_selection_environment())


def source_hashes():
    result = reference_sources()
    for name in ('profile_transport.py', 'profile_host.py', 'profile_cluster.py', 'profile_capacity.py'):
        path = KIT / 'scripts/operations' / name
        result[str(path.relative_to(KIT))] = sha(path)
    for path in (KIT / 'scripts/implementation').glob('*.py'):
        result[str(path.relative_to(KIT))] = sha(path)
    for path in (KIT / 'terraform/profiles').glob('*.json'):
        result[str(path.relative_to(KIT))] = sha(path)
    for path in (KIT / 'terraform/profiles/hackathon').glob('*.json'):
        result[str(path.relative_to(KIT))] = sha(path)
    result['sandbox-kit.config.json'] = sha(KIT / 'sandbox-kit.config.json')
    return result


def nginx_config(hosts, review):
    support = hosts[ENVIRONMENT + '-main-support-1']
    node = hosts[ENVIRONMENT + '-main-control-1']
    config = {'account': SEL['account'], 'region': SEL['region'],
              'instance_id': support['id'], 'private_ip': support['private_ip'],
              'environment': ENVIRONMENT, 'domain': DOMAIN, 'kind': 'mosip',
              'node_ips': [node['private_ip']], 'control_ips': [node['private_ip']],
              'public_hosts': review['main_public_hosts']}
    selected = selected_public_applications(ENVIRONMENT)
    if review.get('public_applications', []) != selected:
        raise ValueError('Public applications differ from the registered configuration and reviewed host scope')
    if selected:
        config['public_applications'] = selected
    return config


def preflight(review, inventory, materials):
    if review.get('scope') != ENVIRONMENT + '-host-bootstrap' or review.get('source_hashes') != source_hashes():
        raise ValueError('Selection host source differs from review')
    if review.get('lock_sha256') != sha(KIT / 'upstream-lock.json') or review.get('phase') not in ('deploy', 'reapply'):
        raise ValueError('Selection host lock or phase differs from review')
    hosts = verify_inventory(inventory, ENVIRONMENT)
    expiry = datetime.datetime.fromisoformat(review['expires_at'].replace('Z', '+00:00'))
    now = datetime.datetime.now(datetime.timezone.utc)
    if expiry.tzinfo is None or not now < expiry <= now + datetime.timedelta(hours=6):
        raise ValueError('Selection host review is outside its six-hour window')
    if set(review['material_hashes']) != {'tls/main.crt', 'tls/main.key'}:
        raise ValueError('Only the reviewed Main certificate and key are accepted')
    for name, digest in review['material_hashes'].items():
        path = materials / name
        if path.is_symlink() or path.stat().st_mode & 0o077 or sha(path) != digest:
            raise ValueError('Protected selected TLS material differs from review')
    if not re.fullmatch(r'vpc-[0-9a-f]{8,17}', review['vpc_id']):
        raise ValueError('Explicit reviewed VPC required')
    volumes = {disk['volume_id'] for host in hosts.values() for disk in host['data_disks'].values()}
    initial = review['initialize_volume_ids']
    if len(volumes) != 2 or len(initial) != len(set(initial)) or not set(initial) <= volumes:
        raise ValueError('Only exact selected retained disks may be initialized')
    if review['phase'] == 'reapply' and initial:
        raise ValueError('Reapply cannot initialize retained disks')
    nginx_configuration(nginx_config(hosts, review))
    return hosts


def verify_ec2(hosts, instances, volumes, vpc):
    expected = {'created-by-sandbox-kit': 'true',
                'sandbox-kit-environment': ENVIRONMENT + '-sandbox-kit',
                'KitEnvironment': ENVIRONMENT}
    by_id = {row['InstanceId']: row for row in instances}
    if len(by_id) != 2 or set(by_id) != {host['id'] for host in hosts.values()}:
        raise ValueError('Selected AWS hosts differ from inventory')
    for host in hosts.values():
        row = by_id[host['id']]
        tags = {tag['Key']: tag['Value'] for tag in row.get('Tags', [])}
        if (any(tags.get(key) != value for key, value in expected.items()) or
                row['VpcId'] != vpc or row['PrivateIpAddress'] != host['private_ip'] or
                row.get('PublicIpAddress') or row['ImageId'] != SEL['ami_id'] or
                row['State']['Name'] != 'running' or row.get('MetadataOptions', {}).get('HttpTokens') != 'required'):
            raise ValueError('Selected AWS host identity, ownership or private placement differs')
    expected_volumes = {disk['volume_id']: (host['id'], disk) for host in hosts.values()
                        for disk in host['data_disks'].values()}
    if len(volumes) != 2 or {row['VolumeId'] for row in volumes} != set(expected_volumes):
        raise ValueError('Selected AWS volumes differ from inventory')
    for row in volumes:
        owner, disk = expected_volumes[row['VolumeId']]
        tags = {tag['Key']: tag['Value'] for tag in row.get('Tags', [])}
        if (any(tags.get(key) != value for key, value in expected.items()) or
                row['Encrypted'] is not True or row['Size'] != disk['size_gib'] or
                len(row['Attachments']) != 1 or row['Attachments'][0]['InstanceId'] != owner or
                row['Attachments'][0]['State'] != 'attached'):
            raise ValueError('Selected AWS volume owner, encryption or attachment differs')


class Transport(ReferenceTransport):
    def configure(self, name, kind, config):
        target = self.args.work / (name + '-' + kind + '.json')
        target.write_text(json.dumps(config) + '\n')
        target.chmod(0o600)
        self.copy(name, target, ROOT + '/configuration.json')
        helpers = [self.review['source_hashes']['scripts/operations/' + filename]
                   for filename in ('profile_host.py', 'reference_host.py')]
        if any(not re.fullmatch('[0-9a-f]{64}', value) for value in helpers):
            raise ValueError('Reviewed host helper digests required')
        route_arg = ''
        if kind == 'nginx' and config.get('public_applications'):
            routes = self.review['source_hashes']['scripts/operations/public_access_routes.py']
            if not re.fullmatch('[0-9a-f]{64}', routes):
                raise ValueError('Reviewed public route helper digest required')
            route_arg = ' --public-routes-sha256 ' + routes
        check = "printf '%s  %s\\n' " + helpers[0] + ' ' + ROOT + '/operations/profile_host.py ' + helpers[1] + ' ' + ROOT + '/operations/reference_host.py | sha256sum -c - >/dev/null && '
        self.remote(name, check + 'sudo /usr/bin/python3 ' + ROOT + '/operations/profile_host.py --kind ' + kind +
                    ' --configuration ' + ROOT + '/configuration.json --lock ' + ROOT + '/upstream-lock.json' +
                    ' --lock-sha256 ' + sha(KIT / 'upstream-lock.json') +
                    ' --helper-sha256 ' + helpers[0] + ' --reference-helper-sha256 ' + helpers[1] + route_arg +
                    ' --source-directory ' + ROOT + '/infra-foundation --artifact-directory ' + ROOT + '/rke2' +
                    ' --execute-reviewed-bootstrap')

    def support(self, name, host, cluster):
        if cluster != 'main' or name != ENVIRONMENT + '-main-support-1':
            raise ValueError('Only selected Main support is reviewed')
        node = self.hosts[ENVIRONMENT + '-main-control-1']
        config = {'account': SEL['account'], 'region': SEL['region'],
                  'instance_id': host['id'], 'domain': DOMAIN,
                  'volumes': {role: disk['volume_id'] for role, disk in host['data_disks'].items()},
                  'initialize_volume_ids': [disk['volume_id'] for disk in host['data_disks'].values()
                                            if disk['volume_id'] in self.review['initialize_volume_ids']],
                  'client_cidrs': [node['private_ip'] + '/32'], 'nfs_uid': 1001, 'nfs_gid': 1001,
                  'nfs_mode': '0777', 'node_private_ip': node['private_ip']}
        target = self.args.work / 'main-support.json'
        target.write_text(json.dumps(config) + '\n')
        target.chmod(0o600)
        self.copy(name, target, ROOT + '/support.json')
        self.remote(name, 'sudo /usr/bin/python3 ' + ROOT + '/operations/foundation_support.py' +
                    ' --configuration ' + ROOT + '/support.json --execute-reviewed-bootstrap')

    def nodes(self, primary):
        def read():
            response = json.loads(self.remote(primary,
                'sudo /var/lib/rancher/rke2/bin/kubectl --kubeconfig=/etc/rancher/rke2/rke2.yaml '
                '--request-timeout=15s get nodes -o json', timeout=30))
            try:
                assert_ready_node({'vm_count': 2, 'hosts': self.hosts}, ENVIRONMENT, response)
            except ValueError:
                raise RuntimeError('Selected node is not ready yet')
            return response
        return wait_for_service(read, timeout=600)

    def nginx(self, name, host, cluster):
        if cluster != 'main' or name != ENVIRONMENT + '-main-support-1':
            raise ValueError('Only selected Main proxy is reviewed')
        self.remote(name, 'sudo install -d -m 0700 /etc/sandbox-kit/tls')
        for source, target in (('main.crt', 'fullchain.pem'), ('main.key', 'privkey.pem')):
            self.copy(name, self.args.materials / 'tls' / source, ROOT + '/tls-material')
            self.remote(name, 'sudo install -m 0600 ' + ROOT + '/tls-material /etc/sandbox-kit/tls/' +
                        target + ' && rm -f ' + ROOT + '/tls-material')
        self.configure(name, 'nginx', nginx_config(self.hosts, self.review))

    def handoffs(self):
        primary = ENVIRONMENT + '-main-control-1'
        support = ENVIRONMENT + '-main-support-1'
        raw = self.remote(primary, 'sudo cat /etc/rancher/rke2/rke2.yaml', sensitive=True)
        if raw.count(b'https://127.0.0.1:6443') != 1:
            raise ValueError('Unexpected selected kubeconfig endpoint')
        raw = raw.replace(b'https://127.0.0.1:6443',
                          ('https://' + self.hosts[support]['private_ip'] + ':6443').encode())
        kubeconfig = self.args.work / 'main.kubeconfig'
        kubeconfig.write_bytes(raw)
        kubeconfig.chmod(0o600)
        raw = self.remote(support, 'sudo cat /var/lib/sandbox-kit/postgres.password', sensitive=True)
        password = self.args.work / 'postgres.password'
        password.write_bytes(raw)
        password.chmod(0o600)
        return {'main_kubeconfig': {'path': str(kubeconfig.resolve()), 'sha256': sha(kubeconfig)},
                'postgres_password': {'path': str(password.resolve()), 'sha256': sha(password)}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('review', 'inventory', 'materials', 'artifacts', 'work', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--review-sha256', required=True)
    parser.add_argument('--ssh-key', type=Path)
    parser.add_argument('--execute-reviewed-bootstrap', action='store_true')
    parser.add_argument('--inspect-reviewed-bootstrap', action='store_true')
    parser.add_argument('--environment', help='registered selection environment; required when several are declared')
    parser.add_argument('--account', help='must equal the registered account (default)')
    parser.add_argument('--region', help='must equal the registered region (default)')
    add_auth_arguments(parser)
    args = parser.parse_args()
    if args.environment or ENVIRONMENT is None:
        if not args.environment:
            raise ValueError('Name the selection environment with --environment')
        select_environment(args.environment)
    args.account, args.region = args.account or SEL['account'], args.region or SEL['region']
    if (args.account, args.region) != (SEL['account'], SEL['region']):
        raise ValueError('Only the registered account and region are permitted')
    if sha(args.review) != args.review_sha256 or args.review.stat().st_mode & 0o077:
        raise ValueError('Protected selected host review changed')
    review = json.loads(args.review.read_bytes())
    if sha(args.inventory) != review['inventory_sha256']:
        raise ValueError('Selected host inventory changed after review')
    inventory = json.loads(args.inventory.read_bytes())
    hosts = preflight(review, inventory, args.materials)
    if not args.execute_reviewed_bootstrap and not args.inspect_reviewed_bootstrap:
        print(json.dumps({'preflight_passed': True, 'hosts': 2, 'executed': False}))
        return
    if args.execute_reviewed_bootstrap and args.inspect_reviewed_bootstrap:
        raise ValueError('Choose host inspection or bootstrap')
    if (os.environ.get('KIT_OPERATION_GUARD') != 'environment/' + ENVIRONMENT or
            review.get('approved') is not True or not review.get('execution_authorization_id')):
        raise ValueError('Approved selected host review and live environment guard required')
    if args.profile and args.profile != SEL['profile']:
        raise ValueError('Only the registered AWS profile is permitted')
    if not args.ssh_key or args.ssh_key.stat().st_mode & 0o077 or sha(args.ssh_key) != review['ssh_key_sha256']:
        raise ValueError('Protected reviewed SSH key required')
    os.umask(0o077)
    args.work.mkdir(parents=True, mode=0o700, exist_ok=True)
    if any(args.work.iterdir()) or args.work.stat().st_mode & 0o077:
        raise ValueError('Use a fresh private host work directory')
    env, aws = session(args)
    transport = Transport(args, review, hosts, env, aws)
    ids = [host['id'] for host in hosts.values()]
    instances = json.loads(transport.run(aws + ['ec2', 'describe-instances', '--instance-ids', *ids, '--output', 'json']))
    volume_ids = [disk['volume_id'] for host in hosts.values() for disk in host['data_disks'].values()]
    volumes = json.loads(transport.run(aws + ['ec2', 'describe-volumes', '--volume-ids', *volume_ids, '--output', 'json']))['Volumes']
    verify_ec2(hosts, [row for reservation in instances['Reservations'] for row in reservation['Instances']],
               volumes, review['vpc_id'])
    transport.authenticate()
    if args.inspect_reviewed_bootstrap:
        result = {'status': 'inspected', 'environment': ENVIRONMENT,
                  'authenticated_host_fingerprints': transport.authenticated,
                  'service_states': transport.inspect(), 'runtime_accepted': False}
        args.output.write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result))
        return
    phases = []
    def timed(name, callback):
        def invoke(*values):
            start = time.monotonic()
            status = 'failed'
            try:
                result = callback(*values)
                status = 'passed'
                return result
            finally:
                phases.append({'phase': name, 'host': values[0],
                               'seconds': round(time.monotonic() - start, 3), 'status': status})
        return invoke
    try:
        result = bootstrap(inventory, ENVIRONMENT,
                           timed('locked-os', transport.install_os),
                           timed('support', transport.support),
                           timed('rke2', transport.rke2),
                           timed('aggregate-ready', transport.nodes),
                           timed('nginx', transport.nginx))
        handoffs = transport.handoffs()
    except Exception:
        args.output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        args.output.write_text(json.dumps({'status': 'failed', 'environment': ENVIRONMENT,
                                          'phase_durations': phases, 'runtime_accepted': False}, indent=2) + '\n')
        raise RuntimeError('Selection bootstrap failed; stop dependent work and use reviewed disposal') from None
    result.update(environment=ENVIRONMENT, profile='hackathon', domain=DOMAIN,
                  phase=review['phase'], execution_authorization_id=review['execution_authorization_id'],
                  private_handoffs=handoffs, authenticated_host_fingerprints=transport.authenticated,
                  phase_durations=phases, runtime_accepted=False)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()

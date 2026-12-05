#!/usr/bin/env python3
"""Thin full-reference host adaptations of pinned Infra settings.

Reads retained templates and runs the actual locked RKE2 vendor installer.
It does not execute upstream Ansible or fetch installers/packages. The original
small-foundation runner remains restricted to its previously reviewed scope.
"""
import argparse
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess

from foundation_support import check_scope, identity, command, mount_volume
from foundation_rke2 import verified_artifacts

KIT = Path(__file__).resolve().parents[2]
SOURCE = KIT / 'terraform/upstream/infra-foundation'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sources(source=None):
    root = Path(source) if source is not None else SOURCE
    manifest = json.loads((root / 'source-manifest.json').read_bytes())
    if manifest['k8s_infra_commit'] != '3c6e5c4e379e0f26bfa9cf31ad762d9037764bc1':
        raise ValueError('Wrong upstream template revision')
    for path, digest in manifest['files_sha256'].items():
        if Path(path).is_absolute() or '..' in Path(path).parts or sha(root / path) != digest:
            raise ValueError('Pinned host template changed')
    if sha(root / 'rke2-templates.json') != manifest['derived_rke2_templates_sha256']:
        raise ValueError('Derived RKE2 template changed')
    return json.loads((root / 'rke2-templates.json').read_bytes())


def private_ipv4(value):
    address = ipaddress.ip_address(value)
    if address.version != 4 or not any(address in ipaddress.ip_network(cidr) for cidr in ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']):
        raise ValueError('Explicit private IPv4 required')
    return str(address)


ENVIRONMENT_ID = re.compile(r'[a-z][a-z0-9-]{0,38}[a-z0-9]')
DOMAIN = re.compile(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+')


def registered_environment(config):
    """The reviewed runner sends the registered environment id and domain from sandbox-kit.config.json.
    The host cannot read that file, so it checks shape and consistency (domain = <environment>.<suffix>)."""
    env, domain = config.get('environment'), config.get('domain', config.get('environment', '') + '.x.y')
    return (isinstance(env, str) and ENVIRONMENT_ID.fullmatch(env) is not None and isinstance(domain, str)
            and len(domain) <= 253 and domain.startswith(env + '.') and DOMAIN.fullmatch(domain) is not None)


def rke2_configuration(config, token, initialized=False):
    fields = {'account', 'region', 'instance_id', 'private_ip', 'environment', 'cluster', 'role', 'node_name', 'primary_ip', 'tls_sans'}
    if set(config) != fields or not registered_environment(config) or config['cluster'] not in ['main', 'observ']:
        raise ValueError('Unexpected reference RKE2 configuration')
    if not re.fullmatch('[0-9a-f]{64}', token):
        raise ValueError('A retained random cluster token is required')
    private_ipv4(config['private_ip'])
    private_ipv4(config['primary_ip'])
    if not config['tls_sans'] or len(config['tls_sans']) != len(set(config['tls_sans'])):
        raise ValueError('Explicit distinct private API TLS SANs required')
    for address in config['tls_sans']:
        private_ipv4(address)
    role = config['role']
    templates = sources()
    if role not in templates:
        raise ValueError('Unknown RKE2 role')
    group = 'control' if role in ['primary', 'control'] else role
    if not re.fullmatch(config['environment'] + '-' + config['cluster'] + '-' + group + '-[1-9][0-9]*', config['node_name']):
        raise ValueError('Node name does not match its cluster/role')
    if (role == 'primary') != (config['primary_ip'] == config['private_ip']):
        raise ValueError('Only the primary may join itself')
    text = json.dumps(copy.deepcopy(templates[role]))
    for placeholder, value in {'<configure-some-token-here>': token, '<node-name>': config['node_name'],
                               '<node-internal-ip>': config['private_ip'], '<primary-server-ip>': config['primary_ip']}.items():
        text = text.replace(placeholder, value)
    result = json.loads(text)
    result.setdefault('node-label', []).extend(['created-by-sandbox-kit=true', 'sandbox-kit-environment=' + config['environment'] + '-sandbox-kit'])
    result['write-kubeconfig-mode'] = '0600'
    if role in ['primary', 'control']:
        result['tls-san'] = config['tls_sans']
    # Infra's etcd template selects dedicated-etcd server flags. Its playbook's
    # agent service choice cannot implement them; only workers use the agent.
    service_type = 'agent' if role == 'worker' else 'server'
    if service_type == 'agent':
        for field in ['disable-apiserver', 'disable-controller-manager', 'disable-scheduler', 'disable-etcd', 'disable', 'write-kubeconfig-mode']:
            result.pop(field, None)
    # The pinned server bootstraps dedicated etcd locally only without a join URL.
    # Retaining it after initialization deadlocks a complete cluster restart.
    if role == 'etcd' and initialized:
        result.pop('server', None)
    return result, service_type


# Reviewed public hosts that must be proxied to the internal gateway because the deployed Gateway of each is selected by `ingressgateway-internal` (see
# nginx_configuration and tests/test_reference_host.py DeployedGatewaysAgreeWithTheRenderedNginx). Main IAM is handled separately.
INTERNAL_GATEWAY_LABELS = ('admin', 'pmp')


def nginx_configuration(config):
    required = {'account', 'region', 'instance_id', 'private_ip', 'environment', 'domain', 'kind', 'node_ips', 'control_ips', 'public_hosts'}
    if not required <= set(config) or set(config) - required - {'public_applications'} or not registered_environment(config) or config['kind'] not in ['mosip', 'observation']:
        raise ValueError('Unexpected reference NGINX configuration')
    address = private_ipv4(config['private_ip'])
    applications = config.get('public_applications', [])
    if not isinstance(applications, list) or (applications and config['kind'] != 'mosip'):
        raise ValueError('Public applications are supported only on the Main proxy')
    if not config['node_ips'] or not config['control_ips'] or not set(config['control_ips']).issubset(config['node_ips']):
        raise ValueError('Explicit app/control-plane backends required')
    for value in config['node_ips']:
        private_ipv4(value)
    if len(config['node_ips']) != len(set(config['node_ips'])):
        raise ValueError('Duplicate backend IPs')
    for host in config['public_hosts']:
        if not re.fullmatch(r'[a-z][a-z0-9-]*\.' + re.escape(config['domain']), host):
            raise ValueError('Unexpected environment host')
    if config['kind'] == 'mosip' and not config['public_hosts']:
        raise ValueError('MOSIP public-gateway hostnames required, even with private-only access')
    public_hosts = list(config['public_hosts'])
    if config['kind'] == 'mosip':
        # The optional UI uses this existing gateway; an unused host has no
        # matching application route when eSignet is disabled.
        esignet_host = 'esignet.' + config['domain']
        if esignet_host not in public_hosts:
            public_hosts.append(esignet_host)
    internal_hosts = []
    if config['kind'] == 'mosip':
        # Main IAM is an internal-gateway host: Keycloak's Gateway (istio-addons-iam) selects `ingressgateway-internal`. A host in the public server_name
        # block is proxied to the PUBLIC gateway (NodePort 30080), which has no route for it and answers 404 (chain 45112880177: token HTTP 404, realm
        # HTTP 404). Whatever the reviewed list says, keep it out of the public block and name it on the internal default server (the selection profile
        # does the same). The other hosts are left exactly as the manually orchestrated chain had them.
        iam_host = 'iam.' + config['domain']
        internal_hosts = [iam_host]
        # The hosts whose own Gateway is selected by `ingressgateway-internal` are the same kind of host. The admin UI (its locked chart: "Domain name to access Admin UI must be
        # secure/internal/over vpn") was proxied to the public gateway (NodePort 30080), which has no route for it, and answered an empty 404 (chain 45256486141, journey on
        # 24 Nov: both admin candidates 404 while prereg and iam were served). The PMP UI is placed the same way and its deployed Gateway `pms/pmp-revamp-gateway` is selected
        # by `ingressgateway-internal` too (retained cluster diagnostics); its HTTP answer was never probed, so a 404 is predicted, not observed. The selection profile already
        # keeps admin internal.
        for label in INTERNAL_GATEWAY_LABELS:
            host = label + '.' + config['domain']
            if host in public_hosts:
                internal_hosts.append(host)
        public_hosts = [host for host in public_hosts if host not in internal_hosts]
    sources()
    text = (SOURCE / ('nginx/' + config['kind'] + '/nginx.conf.sample')).read_text()
    # The default bucket can reject valid environment hostnames in fresh
    # deployments. Allow the full validated DNS-name length on both profiles.
    marker = '# server_names_hash_bucket_size 64;'
    if text.count(marker) != 1:
        raise ValueError('Pinned NGINX template changed; review the server name hash size')
    text = text.replace(marker, 'server_names_hash_bucket_size 512;')
    if internal_hosts:
        internal_marker = '    server{\n        listen <cluster-nginx-internal-ip>:443 ssl default;'
        if text.count(internal_marker) != 1:
            raise ValueError('Pinned NGINX template changed; review the Main IAM route')
        text = text.replace(internal_marker, internal_marker + '\n        server_name ' + ' '.join(internal_hosts) + ';')
    text = text.replace('load_module modules/ngx_stream_module.so;', 'load_module /usr/lib/nginx/modules/ngx_stream_module.so;')
    if 'load_module /usr/lib/nginx/modules/ngx_stream_module.so;' not in text:
        text = 'load_module /usr/lib/nginx/modules/ngx_stream_module.so;\n' + text
    servers = lambda port, nodes: '\n'.join('        server ' + ip + ':' + str(port) + ';' for ip in nodes)
    replacements = {'<cluster-nginx-internal-ip>': address, '<cluster-nginx-public-ip>': address,
                    '<cluster-public-domain-names>': ' '.join(public_hosts),
                    '<cluster-ssl-certificate>': '/etc/sandbox-kit/tls/fullchain.pem',
                    '<cluster-ssl-certificate-key>': '/etc/sandbox-kit/tls/privkey.pem',
                    '<observation-lb-ip>': address,
                    '<observation-ssl-certificate>': '/etc/sandbox-kit/tls/fullchain.pem',
                    '<observation-ssl-certificate-key>': '/etc/sandbox-kit/tls/privkey.pem',
                    '<observation-nodeport-of-all-nodes>': servers(30080, config['node_ips'])}
    for name, port in [('public', 30080), ('internal', 31080), ('minio', 30900), ('postgres', 31432), ('activemq', 31616)]:
        replacements['<cluster-nodeport-' + name + '-of-all-nodes>'] = servers(port, config['node_ips'])
    for placeholder, value in replacements.items():
        text = text.replace(placeholder, value)
    if re.search(r'<[a-z][a-z-]*>', text):
        raise ValueError('Unresolved NGINX template placeholder')
    if applications:
        from public_access_routes import render_public_servers
        public_servers = render_public_servers(config['domain'], address, applications)
        marker = '\n}\n\nstream {'
        if text.count(marker) != 1 or text.count('http {') != 1:
            raise ValueError('Pinned NGINX template changed; review the isolated public listener')
        text = text.replace(marker, '\n' + public_servers + marker, 1)
    if config['kind'] == 'observation':
        # Rancher's external TLS proxy requires long-lived WebSocket/watch streams.
        # Keep the pinned routes/headers and use its documented LB timeouts.
        marker = '        location / {'
        if text.count(marker) != 1: raise ValueError('Observation proxy route is missing or ambiguous')
        text = text.replace(marker, marker + '\n            proxy_connect_timeout 30;\n            proxy_read_timeout 1800;\n            proxy_send_timeout 1800;', 1)
    # Kit keeps Kubernetes administration private through the existing support
    # host; this extends the same small-foundation L4 access boundary.
    api = '\n'
    for port in [6443, 9345]:
        api += '    upstream kit_api_' + str(port) + ' {\n' + servers(port, config['control_ips']) + '\n    }\n'
        api += '    server { listen ' + address + ':' + str(port) + '; proxy_pass kit_api_' + str(port) + '; }\n'
    if re.search(r'(?m)^stream\s*\{', text):
        text = re.sub(r'(?m)^stream\s*\{', lambda match: match.group(0) + api, text, count=1)
    else:
        text += '\nstream {' + api + '}\n'
    return '# managed-by-sandbox-kit\n' + text


def validate_identity(config):
    check_scope(config['account'], config['region'])
    if not re.fullmatch('i-[0-9a-f]{17}', config['instance_id']):
        raise ValueError('Wrong reference instance/account/region')
    private_ipv4(config['private_ip'])


def check_nginx_candidate(candidate):
    """Report a fixed diagnostic category without exposing arbitrary nginx output."""
    result = subprocess.run(['nginx', '-t', '-c', str(candidate)], text=True, capture_output=True)
    if result.returncode:
        if 'could not build server_names_hash' in result.stderr:
            raise RuntimeError('nginx configuration test failed: server name hash capacity')
        raise RuntimeError('nginx configuration test failed: unclassified; inspect protected host failure artifact')


def observ_nfs_configuration(config):
    if set(config) != {'account', 'region', 'instance_id', 'private_ip', 'environment', 'domain', 'volume_id', 'initialize_volume_ids', 'client_cidrs'} or not registered_environment(config):
        raise ValueError('Unexpected OBS NFS configuration')
    volume = config['volume_id']
    if not re.fullmatch('vol-[0-9a-f]{17}', volume) or not set(config['initialize_volume_ids']).issubset({volume}):
        raise ValueError('Explicit owned OBS NFS volume required')
    clients = config['client_cidrs']
    if not clients:
        raise ValueError('Explicit private OBS client networks required')
    for cidr in clients:
        network = ipaddress.ip_network(cidr, strict=True)
        if network.version != 4 or network.prefixlen < 8:
            raise ValueError('Private client network required')
        private_ipv4(str(network.network_address))
        private_ipv4(str(network.broadcast_address))
    return volume, clients


def main():
    global SOURCE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kind', choices=['rke2', 'nginx', 'observ-nfs'], required=True)
    parser.add_argument('--configuration', type=Path, required=True)
    parser.add_argument('--lock', type=Path, required=True)
    parser.add_argument('--lock-sha256', required=True)
    parser.add_argument('--helper-sha256', required=True)
    parser.add_argument('--public-routes-sha256')
    parser.add_argument('--artifact-directory', type=Path)
    parser.add_argument('--source-directory', type=Path, default=SOURCE)
    parser.add_argument('--execute-reviewed-bootstrap', action='store_true')
    args = parser.parse_args()
    SOURCE = args.source_directory
    if sha(args.lock) != args.lock_sha256:
        raise ValueError('Lock changed after review')
    if not re.fullmatch('[0-9a-f]{64}', args.helper_sha256) or sha(Path(__file__)) != args.helper_sha256:
        raise ValueError('Host helper differs from the reviewed source')
    lock = json.loads(args.lock.read_bytes())
    binding = lock['reference_host_bootstrap']
    if binding['source_manifest_sha256'] != sha(SOURCE / 'source-manifest.json'):
        raise ValueError('Host dependency source manifest differs from the reviewed lock')
    config = json.loads(args.configuration.read_bytes())
    validate_identity(config)
    sources()
    if args.kind == 'nginx' and config.get('public_applications'):
        routes = Path(__file__).with_name('public_access_routes.py')
        if not args.public_routes_sha256 or not re.fullmatch('[0-9a-f]{64}', args.public_routes_sha256) or sha(routes) != args.public_routes_sha256:
            raise ValueError('Public route helper differs from the reviewed source')
    if args.kind == 'rke2':
        rke2_configuration(config, '0' * 64)
    elif args.kind == 'nginx':
        nginx_configuration(config)
    else:
        observ_nfs_configuration(config)
    if not args.execute_reviewed_bootstrap:
        print(json.dumps({'configuration_verified': True, 'executed': False}))
        return
    if os.geteuid() != 0:
        raise ValueError('Root is required on the reviewed instance')
    identity(config)
    os.umask(0o077)
    if args.kind == 'rke2':
        if args.artifact_directory is None:
            raise ValueError('Locked RKE2 artifact directory required')
        installer, _ = verified_artifacts(lock, args.artifact_directory)
        directory = Path('/etc/rancher/rke2')
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        token = directory / 'kit-token'
        if not token.exists():
            if config['role'] != 'primary':
                raise ValueError('Joining nodes require the protected primary token handoff')
            with token.open('x') as stream:
                stream.write(secrets.token_hex(32) + '\n')
        if token.stat().st_mode & 0o077:
            raise ValueError('Retained cluster token permissions are unsafe')
        initialized = Path('/var/lib/rancher/rke2/server/db/etcd/member').is_dir()
        joining_node, service_type = rke2_configuration(config, token.read_text().strip())
        node, _ = rke2_configuration(config, token.read_text().strip(), initialized=initialized)
        target = directory / 'config.yaml'
        if target.exists() and (target.stat().st_mode & 0o077 or json.loads(target.read_bytes()) not in (node, joining_node)):
            raise ValueError('Existing node configuration differs; reviewed migration required')
        if not target.exists() or json.loads(target.read_bytes()) != node:
            target.write_text(json.dumps(node, indent=2) + '\n')
        binary = Path('/usr/local/bin/rke2')
        if not binary.exists():
            env = dict(os.environ, INSTALL_RKE2_ARTIFACT_PATH=str(args.artifact_directory.resolve()),
                       INSTALL_RKE2_VERSION=installer['version'], INSTALL_RKE2_TYPE=service_type, INSTALL_RKE2_METHOD='tar')
            subprocess.run(['sh', str(args.artifact_directory / 'install.sh')], env=env, check=True)
        if installer['version'] not in command(str(binary), '--version').stdout:
            raise ValueError('Installed RKE2 differs from lock')
        command('systemctl', 'enable', '--now', 'rke2-' + service_type)
        command('systemctl', 'is-active', '--quiet', 'rke2-' + service_type)
        if config['role'] == 'etcd' and Path('/var/lib/rancher/rke2/server/db/etcd/member').is_dir():
            retained, _ = rke2_configuration(config, token.read_text().strip(), initialized=True)
            target.write_text(json.dumps(retained, indent=2) + '\n')
    elif args.kind == 'nginx':
        certificate = Path('/etc/sandbox-kit/tls/fullchain.pem')
        key = Path('/etc/sandbox-kit/tls/privkey.pem')
        if not certificate.is_file() or not key.is_file() or key.stat().st_mode & 0o077:
            raise ValueError('Protected reviewed TLS material required')
        candidate = Path('/etc/nginx/kit-candidate.conf')
        candidate.write_text(nginx_configuration(config))
        check_nginx_candidate(candidate)
        candidate.replace('/etc/nginx/nginx.conf')
        command('systemctl', 'enable', '--now', 'nginx')
        # A reload keeps the old configuration when new listeners conflict with
        # sockets the support phase already bound (0.0.0.0:6443 vs <ip>:6443).
        command('systemctl', 'restart', 'nginx')
    else:
        volume, clients = observ_nfs_configuration(config)
        mount_volume(volume, '/srv/nfs', config['initialize_volume_ids'])
        share = Path('/srv/nfs/mosip/' + config['domain'])
        share.mkdir(parents=True, exist_ok=True)
        os.chmod(share, 0o777)
        Path('/etc/exports.d').mkdir(exist_ok=True)
        Path('/etc/exports.d/sandboxkit-observ.exports').write_text(str(share) + ' ' + ' '.join(c + '(rw,sync,no_subtree_check,no_root_squash)' for c in clients) + '\n')
        dropin = Path('/etc/systemd/system/nfs-server.service.d')
        dropin.mkdir(parents=True, exist_ok=True)
        (dropin / 'mounts.conf').write_text('[Unit]\nRequiresMountsFor=/srv/nfs\n')
        command('systemctl', 'daemon-reload')
        command('systemctl', 'enable', '--now', 'nfs-server')
        command('exportfs', '-ra')
    print(json.dumps({'host_bootstrap_executed': True, 'kind': args.kind,
                      'cluster_readiness_accepted': False, 'functional_compatibility_accepted': False}))


if __name__ == '__main__':
    main()

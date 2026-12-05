#!/usr/bin/env python3
"""Pinned one-node RKE2 and Main NGINX setup for the internal hackathon profile."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

from foundation_rke2 import verified_artifacts
from foundation_support import check_scope, command, identity
import reference_host


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def rke2_configuration(config, token):
    required = {'account', 'region', 'instance_id', 'private_ip', 'environment', 'cluster',
                'role', 'node_name', 'primary_ip', 'tls_sans'}
    if set(config) != required or not reference_host.registered_environment(config) or config['cluster'] != 'main' or config['role'] != 'primary':
        raise ValueError('Only the registered one-node Main cluster is supported')
    if config['node_name'] != config['environment'] + '-main-control-1' or config['primary_ip'] != config['private_ip']:
        raise ValueError('Primary node identity differs from the selection inventory')
    check_scope(config['account'], config['region'])
    if not re.fullmatch(r'i-[0-9a-f]{17}', config['instance_id']):
        raise ValueError('Unexpected selected instance identity')
    reference_host.private_ipv4(config['private_ip'])
    if len(config['tls_sans']) != 2 or len(set(config['tls_sans'])) != 2 or config['private_ip'] not in config['tls_sans']:
        raise ValueError('The node and support host require distinct private TLS SANs')
    for address in config['tls_sans']:
        reference_host.private_ipv4(address)
    if not re.fullmatch(r'[0-9a-f]{64}', token):
        raise ValueError('A retained random cluster token is required')
    template = reference_host.sources()['primary']
    value = json.dumps(template)
    for marker, replacement in {'<configure-some-token-here>': token,
                                '<node-name>': config['node_name'],
                                '<node-internal-ip>': config['private_ip'],
                                '<primary-server-ip>': config['private_ip']}.items():
        value = value.replace(marker, replacement)
    result = json.loads(value)
    result.setdefault('node-label', []).extend([
        'created-by-sandbox-kit=true', 'sandbox-kit-environment=' + config['environment'] + '-sandbox-kit'])
    result['write-kubeconfig-mode'] = '0600'
    result['tls-san'] = config['tls_sans']
    return result


def nginx_configuration(config):
    required = {'account', 'region', 'instance_id', 'private_ip', 'environment', 'domain', 'kind',
                'node_ips', 'control_ips', 'public_hosts'}
    if not required <= set(config) or set(config) - required - {'public_applications'} or not reference_host.registered_environment(config) or config['kind'] != 'mosip':
        raise ValueError('Only selected Main NGINX is supported')
    check_scope(config['account'], config['region'])
    if not re.fullmatch(r'i-[0-9a-f]{17}', config['instance_id']):
        raise ValueError('Unexpected selected support identity')
    address = reference_host.private_ipv4(config['private_ip'])
    if len(config['node_ips']) != 1 or config['control_ips'] != config['node_ips'] or not config['public_hosts']:
        raise ValueError('Exactly one reviewed Main backend is required')
    node = reference_host.private_ipv4(config['node_ips'][0])
    domain = config['domain']
    if any(host != domain and not re.fullmatch(r'[a-z][a-z0-9-]*\.' + re.escape(domain), host)
           for host in config['public_hosts']):
        raise ValueError('Selected public host differs from the environment domain')
    reference_host.sources()
    text = (reference_host.SOURCE / 'nginx/mosip/nginx.conf.sample').read_text()
    text = text.replace('load_module modules/ngx_stream_module.so;',
                        'load_module /usr/lib/nginx/modules/ngx_stream_module.so;')
    if 'load_module /usr/lib/nginx/modules/ngx_stream_module.so;' not in text:
        text = 'load_module /usr/lib/nginx/modules/ngx_stream_module.so;\n' + text
    hosts = list(config['public_hosts'])
    iam_host = 'iam.' + domain
    if iam_host not in hosts:
        raise ValueError('Main IAM must be present in the reviewed host list')
    internal_hosts = [host for host in hosts if host in (iam_host, 'admin.' + domain)]
    public_hosts = [host for host in hosts if host not in internal_hosts]
    esignet = 'esignet.' + domain
    if esignet not in public_hosts:
        public_hosts.append(esignet)
    internal_marker = '    server{\n        listen <cluster-nginx-internal-ip>:443 ssl default;'
    if text.count(internal_marker) != 1:
        raise ValueError('Pinned NGINX template changed; review the Main IAM route')
    text = text.replace(internal_marker, internal_marker + '\n        server_name ' + ' '.join(internal_hosts) + ';')
    replacements = {'<cluster-nginx-internal-ip>': address,
                    '<cluster-nginx-public-ip>': address,
                    '<cluster-public-domain-names>': ' '.join(public_hosts),
                    '<cluster-ssl-certificate>': '/etc/sandbox-kit/tls/fullchain.pem',
                    '<cluster-ssl-certificate-key>': '/etc/sandbox-kit/tls/privkey.pem',
                    '<observation-lb-ip>': address,
                    '<observation-ssl-certificate>': '/etc/sandbox-kit/tls/fullchain.pem',
                    '<observation-ssl-certificate-key>': '/etc/sandbox-kit/tls/privkey.pem',
                    '<observation-nodeport-of-all-nodes>': '        server ' + node + ':30080;'}
    for name, port in [('public', 30080), ('internal', 31080), ('minio', 30900),
                       ('postgres', 31432), ('activemq', 31616)]:
        replacements['<cluster-nodeport-' + name + '-of-all-nodes>'] = '        server ' + node + ':' + str(port) + ';'
    for marker, replacement in replacements.items():
        text = text.replace(marker, replacement)
    if re.search(r'<[a-z][a-z-]*>', text):
        raise ValueError('Unresolved pinned NGINX template placeholder')
    # The environment hostnames (for example esignet.<env>.<dns-suffix>) overflow the default 64 byte
    # bucket, so the pinned sample's commented directive is enabled with room for the longest reviewed name.
    marker = '# server_names_hash_bucket_size 64;'
    if text.count(marker) != 1:
        raise ValueError('Pinned NGINX template changed; review the server name hash size')
    text = text.replace(marker, 'server_names_hash_bucket_size 128;')
    applications = config.get('public_applications', [])
    if not isinstance(applications, list):
        raise ValueError('Public applications must be a list')
    if applications:
        from public_access_routes import render_public_servers
        marker = '\n}\n\nstream {'
        if text.count(marker) != 1 or text.count('http {') != 1:
            raise ValueError('Pinned NGINX template changed; review the isolated public listener')
        text = text.replace('server_names_hash_bucket_size 128;', 'server_names_hash_bucket_size 512;')
        text = text.replace(marker, '\n' + render_public_servers(domain, address, applications) + marker, 1)
    api = '\n'
    for port in (6443, 9345):
        api += '    upstream kit_api_' + str(port) + ' {\n        server ' + node + ':' + str(port) + ';\n    }\n'
        api += '    server { listen ' + address + ':' + str(port) + '; proxy_pass kit_api_' + str(port) + '; }\n'
    if re.search(r'(?m)^stream\s*\{', text):
        text = re.sub(r'(?m)^stream\s*\{', lambda match: match.group(0) + api, text, count=1)
    else:
        text += '\nstream {' + api + '}\n'
    return '# managed-by-sandbox-kit\n' + text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kind', choices=('rke2', 'nginx'), required=True)
    parser.add_argument('--configuration', type=Path, required=True)
    parser.add_argument('--lock', type=Path, required=True)
    parser.add_argument('--lock-sha256', required=True)
    parser.add_argument('--helper-sha256', required=True)
    parser.add_argument('--reference-helper-sha256', required=True)
    parser.add_argument('--public-routes-sha256')
    parser.add_argument('--artifact-directory', type=Path)
    parser.add_argument('--source-directory', type=Path, required=True)
    parser.add_argument('--execute-reviewed-bootstrap', action='store_true')
    args = parser.parse_args()
    reference_host.SOURCE = args.source_directory
    if sha(args.lock) != args.lock_sha256 or sha(__file__) != args.helper_sha256:
        raise ValueError('Reviewed lock or profile helper changed')
    if (not re.fullmatch('[0-9a-f]{64}', args.reference_helper_sha256) or
            sha(Path(reference_host.__file__)) != args.reference_helper_sha256):
        raise ValueError('Reviewed reference helper changed')
    lock = json.loads(args.lock.read_bytes())
    if lock['reference_host_bootstrap']['source_manifest_sha256'] != sha(reference_host.SOURCE / 'source-manifest.json'):
        raise ValueError('Pinned host templates differ from the lock')
    config = json.loads(args.configuration.read_bytes())
    if args.kind == 'nginx' and config.get('public_applications'):
        helper = Path(reference_host.__file__).with_name('public_access_routes.py')
        if not args.public_routes_sha256 or not re.fullmatch('[0-9a-f]{64}', args.public_routes_sha256) or sha(helper) != args.public_routes_sha256:
            raise ValueError('Public route helper differs from the reviewed source')
    if args.kind == 'rke2':
        rke2_configuration(config, '0' * 64)
    else:
        nginx_configuration(config)
    if not args.execute_reviewed_bootstrap:
        print(json.dumps({'configuration_verified': True, 'executed': False}))
        return
    if os.geteuid() != 0:
        raise ValueError('Root is required on the reviewed instance')
    identity(config)
    os.umask(0o077)
    if args.kind == 'rke2':
        if args.artifact_directory is None:
            raise ValueError('Locked RKE2 artifacts required')
        installer, _ = verified_artifacts(lock, args.artifact_directory)
        directory = Path('/etc/rancher/rke2')
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        token = directory / 'kit-token'
        if not token.exists():
            token.write_text(secrets.token_hex(32) + '\n')
        if token.stat().st_mode & 0o077:
            raise ValueError('Retained cluster token permissions are unsafe')
        node = rke2_configuration(config, token.read_text().strip())
        target = directory / 'config.yaml'
        if target.exists() and (target.stat().st_mode & 0o077 or json.loads(target.read_bytes()) != node):
            raise ValueError('Retained node configuration differs from the reviewed shape')
        if not target.exists():
            target.write_text(json.dumps(node, indent=2) + '\n')
        binary = Path('/usr/local/bin/rke2')
        if not binary.exists():
            env = dict(os.environ, INSTALL_RKE2_ARTIFACT_PATH=str(args.artifact_directory.resolve()),
                       INSTALL_RKE2_VERSION=installer['version'], INSTALL_RKE2_TYPE='server', INSTALL_RKE2_METHOD='tar')
            subprocess.run(['sh', str(args.artifact_directory / 'install.sh')], env=env, check=True)
        if installer['version'] not in command(str(binary), '--version').stdout:
            raise ValueError('Installed RKE2 differs from lock')
        command('systemctl', 'enable', '--now', 'rke2-server')
        command('systemctl', 'is-active', '--quiet', 'rke2-server')
    else:
        certificate = Path('/etc/sandbox-kit/tls/fullchain.pem')
        key = Path('/etc/sandbox-kit/tls/privkey.pem')
        if not certificate.is_file() or not key.is_file() or key.stat().st_mode & 0o077:
            raise ValueError('Protected reviewed TLS material required')
        candidate = Path('/etc/nginx/kit-candidate.conf')
        candidate.write_text(nginx_configuration(config))
        check = subprocess.run(['nginx', '-t', '-c', str(candidate)], capture_output=True, text=True)
        if check.returncode:
            # nginx -t reports configuration diagnostics only (paths, line numbers, TLS file errors), never secrets.
            sys.stderr.write('nginx -t failed: ' + check.stderr.strip()[-1500:] + '\n')
            raise RuntimeError('nginx failed with exit ' + str(check.returncode))
        candidate.replace('/etc/nginx/nginx.conf')
        command('systemctl', 'enable', '--now', 'nginx')
        command('systemctl', 'restart', 'nginx')
    print(json.dumps({'host_bootstrap_executed': True, 'kind': args.kind,
                      'runtime_accepted': False}))


if __name__ == '__main__':
    main()

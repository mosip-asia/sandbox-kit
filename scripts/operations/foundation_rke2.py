#!/usr/bin/env python3
"""Install the small harness's single RKE2 server from verified local artifacts.

No mutable installer fetch, image index fetch or vendor Ansible execution.
Explicit execution and matching instance identity are required. Multi-node and
OBS setup remain gated until their own adapters and acceptance checks exist.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

from foundation_support import check_scope, command, identity


def verified_artifacts(lock, artifact_directory):
    installer = next(a for a in lock['foundation_artifacts'] if a.get('name') == 'rke2' and a['type'] == 'installer_source')
    release = next(a for a in lock['foundation_artifacts'] if a.get('name') == 'rke2' and a['type'] == 'release_manifest')
    expected = {'install.sh': installer['sha256'], 'sha256sum-amd64.txt': release['sha256']}
    expected.update({p['filename']: p['sha256'] for p in release['payloads'] if p['filename'] in ['rke2.linux-amd64.tar.gz', 'rke2-images.linux-amd64.tar.zst']})
    if len(expected) != 4 or installer['version'] != 'v1.28.9+rke2r1' or release['version'] != installer['version']:
        raise ValueError('Incomplete reviewed RKE2 payload set')
    for name, digest in expected.items():
        hasher = hashlib.sha256()
        with (artifact_directory / name).open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                hasher.update(chunk)
        if hasher.hexdigest() != digest:
            raise ValueError('RKE2 artifact digest mismatch')
    return installer, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lock', type=Path, required=True)
    parser.add_argument('--lock-sha256', required=True)
    parser.add_argument('--artifact-directory', type=Path, required=True)
    parser.add_argument('--instance-id')
    parser.add_argument('--account', help='registered AWS account, passed by the reviewed runner')
    parser.add_argument('--region', help='registered AWS region, passed by the reviewed runner')
    parser.add_argument('--node-name')
    parser.add_argument('--private-ip')
    parser.add_argument('--execute-reviewed-bootstrap', action='store_true')
    args = parser.parse_args()
    def sha(path):
        digest = hashlib.sha256()
        with path.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(chunk)
        return digest.hexdigest()
    if sha(args.lock) != args.lock_sha256:
        raise ValueError('Lock digest mismatch')
    lock = json.loads(args.lock.read_bytes())
    installer, expected = verified_artifacts(lock, args.artifact_directory)
    if not args.execute_reviewed_bootstrap:
        print(json.dumps({'artifacts_verified': len(expected), 'executed': False}))
        return
    if os.geteuid() != 0 or not args.instance_id or not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]-main-[1-9][0-9]*', args.node_name or ''):
        raise ValueError('Root, concrete instance ID and reviewed node name required')
    if not ipaddress.ip_address(args.private_ip).is_private:
        raise ValueError('Explicit private node IP required')
    check_scope(args.account, args.region)
    identity({'account': args.account, 'region': args.region, 'instance_id': args.instance_id, 'private_ip': args.private_ip})
    os.umask(0o077)
    directory = Path('/etc/rancher/rke2')
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    token = directory / 'kit-token'
    if not token.exists():
        with token.open('x') as stream:
            stream.write(secrets.token_hex(32) + '\n')
    value = token.read_text().strip()
    if not re.fullmatch('[0-9a-f]{64}', value) or token.stat().st_mode & 0o077:
        raise ValueError('Unexpected or insufficiently protected retained cluster token')
    config = {'token': value, 'node-name': args.node_name, 'node-ip': args.private_ip,
              'node-label': ['rke2-upgrade=true'], 'disable': ['rke2-ingress-nginx'], 'write-kubeconfig-mode': '0600',
              'tls-san': [args.private_ip]}
    config_file = directory / 'config.yaml'
    if config_file.exists() and json.loads(config_file.read_bytes()) != config:
        raise ValueError('Existing RKE2 configuration differs; requires reviewed migration')
    if config_file.exists() and config_file.stat().st_mode & 0o077:
        raise ValueError('Existing RKE2 configuration is insufficiently protected')
    if not config_file.exists():
        config_file.write_text(json.dumps(config, indent=2) + '\n')
    env = dict(os.environ, INSTALL_RKE2_ARTIFACT_PATH=str(args.artifact_directory.resolve()),
               INSTALL_RKE2_VERSION=installer['version'], INSTALL_RKE2_TYPE='server', INSTALL_RKE2_METHOD='tar')
    binary = Path('/usr/local/bin/rke2')
    if not binary.exists():
        subprocess.run(['sh', str(args.artifact_directory / 'install.sh')], env=env, check=True)
    if installer['version'] not in command('/usr/local/bin/rke2', '--version').stdout:
        raise ValueError('Installed RKE2 version differs from lock')
    command('systemctl', 'enable', '--now', 'rke2-server')
    kubectl = Path('/var/lib/rancher/rke2/bin/kubectl')
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        if kubectl.exists():
            result = subprocess.run([str(kubectl), '--kubeconfig=/etc/rancher/rke2/rke2.yaml',
                                     '--request-timeout=10s', 'get', 'node', args.node_name, '-o', 'json'],
                                    capture_output=True, text=True, timeout=15)
            if result.returncode == 0 and any(c['type'] == 'Ready' and c['status'] == 'True'
                                             for c in json.loads(result.stdout)['status'].get('conditions', [])):
                break
        time.sleep(5)
    else:
        raise RuntimeError('RKE2 did not establish a Ready node within the reviewed 600-second deadline')
    print(json.dumps({'rke2_version': installer['version'], 'node_ready': True, 'functional_compatibility_accepted': False}))


if __name__ == '__main__':
    main()

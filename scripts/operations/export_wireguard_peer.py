#!/usr/bin/env python3
"""Export the runner peer through an ephemeral CMS envelope, never plaintext SSM output.

Runner-only: this reads runner.key, not a personal peer. Never distribute the
result to human users; dedicated human peer provisioning is separate work.

Run with a protected Terraform output and tfvars file. This does not rotate keys.
AWS command history contains only a public encryption certificate and ciphertext.
"""
import argparse
import base64
import configparser
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import time

from aws_session import session


def endpoint_is_stable(call, instance_id):
    """True when the instance has an Elastic IP of its own, so a stop and start does not change the endpoint. Anything unreadable counts as not stable (the safe answer: refresh)."""
    try:
        return bool(call('ec2', 'describe-addresses', '--filters', 'Name=instance-id,Values=' + instance_id)['Addresses'])
    except Exception:
        return False


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--profile', required=True)
    p.add_argument('--account', required=True)
    p.add_argument('--region', required=True)
    p.add_argument('--inputs', type=Path, required=True)
    p.add_argument('--handoff', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--evidence', type=Path, required=True)
    a = p.parse_args()
    a.oidc_role_arn = None
    env, aws = session(a)
    cfg = json.loads(a.inputs.read_text())
    assert (cfg['aws_profile'], cfg['account_id'], cfg['region']) == (a.profile, a.account, a.region)
    h = json.loads(a.handoff.read_text())['contract']['value']['resource_handoff']
    host = h['wireguard_host']
    assert h['shared_base_id'] == cfg['shared_base_id']
    assert not a.output.exists(), 'Refuse to overwrite an existing peer file'

    def call(*args):
        return json.loads(subprocess.check_output(aws + list(args) + ['--output', 'json'], env=env))

    instance = call('ec2', 'describe-instances', '--instance-ids', host['instance_id'])['Reservations'][0]['Instances'][0]
    tags = {t['Key']: t['Value'] for t in instance['Tags']}
    assert all(tags.get(k) == v for k, v in {
        'ManagedBy': 'mosip-sandbox-kit', 'KitOwner': 'shared-base',
        'KitSharedBase': h['shared_base_id'], 'KitRole': 'wireguard'}.items())
    assert instance['State']['Name'] == 'running'
    assert instance['PrivateIpAddress'] == host['private_ip']
    access = cfg['access_configuration']
    peer_ip = str(ipaddress.ip_network(access['vpn_cidr'])[2])
    with tempfile.TemporaryDirectory(prefix='peer-envelope-', dir=a.output.parent) as tmp:
        os.chmod(tmp, 0o700)
        tmp = Path(tmp)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-days', '1',
                        '-subj', '/CN=sandboxkit-one-time-peer-envelope', '-keyout', str(tmp/'key.pem'),
                        '-out', str(tmp/'cert.pem')], check=True, capture_output=True)
        cert = base64.b64encode((tmp/'cert.pem').read_bytes()).decode()
        # These checks print no key/configuration. Any failure aborts before export.
        script = '''set -euo pipefail
umask 077
test -f /var/lib/sandboxkit/access-ready
cloud-init status --wait >/dev/null
systemctl is-active --quiet wg-quick@wg0
test "$(stat -c %a /etc/wireguard/runner.key)" = 600
test "$(sysctl -n net.ipv4.ip_forward)" = 1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf %s CERT | base64 -d > "$work/cert.pem"
{
  printf '[Interface]\\nAddress = PEER/32\\nMTU = MTU_VALUE\\nPrivateKey = '
  cat /etc/wireguard/runner.key
  printf '\\n[Peer]\\nPublicKey = '
  wg pubkey < /etc/wireguard/server.key
  printf 'Endpoint = ENDPOINT:PORT\\nAllowedIPs = NETWORK\\nPersistentKeepalive = 25\\n'
} > "$work/peer.conf"
openssl cms -encrypt -aes256 -binary -outform DER -in "$work/peer.conf" -out "$work/encrypted" "$work/cert.pem"
base64 -w0 "$work/encrypted"
'''
        replacements = {'CERT': shlex.quote(cert), 'PEER': peer_ip, 'MTU_VALUE': str(access['mtu']),
                        'ENDPOINT': instance['PublicIpAddress'], 'PORT': str(access['udp_port']),
                        'NETWORK': access['network_cidr']}
        for key, value in replacements.items():
            script = script.replace(key, value)
        params = {'commands': ["bash <<'SANDBOXKIT_EXPORT'\n" + script + '\nSANDBOXKIT_EXPORT'], 'executionTimeout': ['120']}
        command = call('ssm', 'send-command', '--instance-ids', host['instance_id'],
                       '--document-name', 'AWS-RunShellScript', '--parameters', json.dumps(params),
                       '--comment', 'Sandbox Kit approved encrypted peer export')['Command']['CommandId']
        result = None
        for _ in range(40):
            try:
                result = call('ssm', 'get-command-invocation', '--command-id', command, '--instance-id', host['instance_id'])
            except subprocess.CalledProcessError:
                time.sleep(2)
                continue
            if result['Status'] not in ['Pending', 'InProgress', 'Delayed']:
                break
            time.sleep(2)
        assert result and result['Status'] == 'Success', 'SSM readiness/export failed; inspect command status without printing output'
        (tmp/'encrypted').write_bytes(base64.b64decode(result['StandardOutputContent'], validate=True))
        subprocess.run(['openssl', 'cms', '-decrypt', '-binary', '-inform', 'DER', '-in', str(tmp/'encrypted'),
                        '-recip', str(tmp/'cert.pem'), '-inkey', str(tmp/'key.pem'), '-out', str(tmp/'peer.conf')],
                       check=True, capture_output=True)
        peer = (tmp/'peer.conf').read_text()
        parsed = configparser.ConfigParser()
        parsed.read_string(peer)
        assert parsed.sections() == ['Interface', 'Peer']
        assert parsed['Interface']['Address'] == peer_ip + '/32'
        assert parsed['Peer']['AllowedIPs'] == access['network_cidr']
        assert parsed['Peer']['Endpoint'] == instance['PublicIpAddress'] + ':' + str(access['udp_port'])
        assert len(base64.b64decode(parsed['Interface']['PrivateKey'], validate=True)) == 32
        assert len(base64.b64decode(parsed['Peer']['PublicKey'], validate=True)) == 32
        with a.output.open('x') as f:
            os.chmod(a.output, 0o600)
            f.write(peer)
        evidence = {'instance_id': host['instance_id'], 'ssm_command_id': command,
                    'status': 'Success', 'cloud_init_ready': True, 'wireguard_service_active': True,
                    'key_mode_600': True, 'ip_forward_enabled': True,
                    'export_transport': 'ephemeral RSA3072 CMS AES256 envelope; ciphertext only in SSM output',
                    'protected_peer_path': str(a.output.resolve()),
                    'peer_sha256': hashlib.sha256(peer.encode()).hexdigest(),
                    'endpoint_requires_refresh_after_stop_start': not endpoint_is_stable(call, host['instance_id'])}
        a.evidence.write_text(json.dumps(evidence, indent=2) + '\n')
        print(json.dumps(evidence))


if __name__ == '__main__':
    main()

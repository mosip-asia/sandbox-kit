"""Small post-publication public-path check for the reviewed entry.

The runner must reach the public addresses without using a WireGuard interface.
Only fixed paths and status counts are reported. The broader private and public
probe matrix is a separate acceptance step.
"""
import ipaddress
import json
import os
import socket
import subprocess
import time
from urllib.parse import urlencode


def verify(domain, *, resolve=socket.getaddrinfo, run=subprocess.run, connect=socket.create_connection):
    hosts = [label + '.' + domain for label in ('register', 'iam')]
    interfaces = run(['sudo', '-n', 'wg', 'show', 'interfaces'], capture_output=True, text=True, timeout=15, check=True).stdout.split()
    addresses = {}
    for host in hosts:
        ips = sorted({item[4][0] for item in resolve(host, 443, type=socket.SOCK_STREAM)})
        if not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips):
            raise ValueError('Public entry did not resolve exclusively to public addresses')
        for ip in ips:
            route = json.loads(run(['ip', '-j', 'route', 'get', ip], capture_output=True, text=True, timeout=15, check=True).stdout)
            if len(route) != 1 or not route[0].get('dev') or route[0]['dev'] in interfaces:
                raise ValueError('Public entry did not use a non-WireGuard route')
        addresses[host] = ips
    public_addresses = sorted(set(addresses[hosts[0]]) | set(addresses[hosts[1]]))
    private_names = ('api', 'admin', 'pmp', 'prereg', 'esignet', 'kibana', 'kafka', 'kafka-ui', 'rancher', 'iam-observ')
    for label in private_names:
        try:
            answers = resolve(label + '.' + domain, 443, type=socket.SOCK_STREAM)
        except socket.gaierror:
            continue
        if any(ipaddress.ip_address(item[4][0]).is_global for item in answers):
            raise ValueError('A private site has a publicly routable DNS answer')
    auth = '/auth/realms/register-id/protocol/openid-connect/auth?' + urlencode({
        'client_id': 'register-id', 'response_type': 'code', 'scope': 'openid',
        'redirect_uri': 'https://' + hosts[0] + '/api/login/callback',
        'code_challenge': 'a' * 43, 'code_challenge_method': 'S256'})
    checks = ((hosts[0], '/', '200'), (hosts[0], '/api/login/start', '302'),
              (hosts[0], '/models/ssd_mobilenetv1_model-weights_manifest.json', '200'), (hosts[0], '/desk', '200'),
              # Staff APIs are public, so each must refuse a request that carries no staff session.
              *((hosts[0], '/api/' + path, '401') for path in ('staff', 'audit', 'citizens', 'checks', 'reports')),
              (hosts[1], auth, '200'), (hosts[1], '/auth/admin/master/console/', '404'),
              (hosts[1], '/auth/realms/master', '404'))
    for host, path, expected in checks:
        for address in addresses[host]:
            resolved = '[' + address + ']' if ':' in address else address
            result = run(['curl', '--disable', '--noproxy', '*', '--silent', '--show-error', '--max-time', '20',
                          '--resolve', host + ':443:' + resolved, '--output', '/dev/null', '--write-out', '%{http_code}',
                          '--', 'https://' + host + path], capture_output=True, text=True, timeout=30, check=False)
            if result.returncode or result.stdout.strip() != expected:
                raise ValueError('The public entry failed a fixed route check')
    for label in ('public-entry-unrecognized', 'admin', 'kibana', 'kafka', 'kafka-ui', 'rancher'):
        unknown = label + '.' + domain
        for address in public_addresses:
            resolved = '[' + address + ']' if ':' in address else address
            result = run(['curl', '--disable', '--noproxy', '*', '--silent', '--show-error', '--max-time', '20',
                          '--resolve', unknown + ':443:' + resolved, '--output', '/dev/null', '--write-out', '%{http_code}',
                          '--', 'https://' + unknown + '/'], capture_output=True, text=True, timeout=30, check=False)
            if result.returncode != 35:
                raise ValueError('The public entry did not reject an unknown TLS hostname')
    for address in public_addresses:
        resolved = '[' + address + ']' if ':' in address else address
        result = run(['curl', '--disable', '--noproxy', '*', '--silent', '--show-error', '--max-time', '20',
                      '--resolve', hosts[0] + ':443:' + resolved, '--header', 'Host: kibana.' + domain,
                      '--output', '/dev/null', '--write-out', '%{http_code}', '--', 'https://' + hosts[0] + '/'],
                     capture_output=True, text=True, timeout=30, check=False)
        if result.returncode or result.stdout.strip() not in ('400', '421'):
            raise ValueError('The public entry accepted a private Host header')
    ports = (80, 9000, 5432, 61616, 9092, 8443, 6443, 9345)
    for address in public_addresses:
        for port in ports:
            try:
                connection = connect((address, port), timeout=2)
            except OSError:
                continue
            connection.close()
            raise ValueError('The public entry accepted a non-HTTPS connection')
    return {'public_routes_passed': len(checks), 'unknown_sni_rejected': True,
            'private_dns_names_checked': len(private_names), 'blocked_ports_checked': len(ports),
            'public_addresses_checked': len(public_addresses)}


def verify_after_publication(domain, *, attempts=6, sleep=None):
    """New records and targets take a short while to answer everywhere; repeat before the caller removes the entry."""
    for attempt in range(attempts):
        try:
            return verify(domain)
        except (ValueError, OSError, subprocess.SubprocessError):
            if attempt + 1 == attempts:
                raise
            (sleep or time.sleep)(20)


def main():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
    import kit_environments as ke
    environment = os.environ['KIT_ENVIRONMENT']
    result = verify_after_publication(ke.environment(environment, ke.load())['domain'])
    summary = '## Public entry checks\n\n- Fixed routes: %d passed.\n- Unknown TLS names: rejected.\n- Private DNS names: %d checked.\n- Non-HTTPS ports: %d blocked.\n- Public addresses checked: %d.\n' % (
        result['public_routes_passed'], result['private_dns_names_checked'], result['blocked_ports_checked'], result['public_addresses_checked'])
    print(summary, end='')
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as stream:
            stream.write(summary)


if __name__ == '__main__':
    main()

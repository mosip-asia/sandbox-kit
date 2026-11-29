#!/usr/bin/env python3
"""The VPN peer program against a real Linux network: real WireGuard, `ip` and `iptables`, in throwaway network namespaces. Run as root on a disposable runner.

Namespaces: `kitgw` (the gateway, configured from the Kit's own boot template), `kituser1`, `kituser2` (people's devices, which make their own keys) and `kithosts`
(a web host of the environment, and another host that must stay unreachable). Reachability is decided by real TCP connections. No cloud, no SSM, no secrets."""
import base64
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

KIT = Path(__file__).resolve().parents[2]
PROGRAM = KIT / 'scripts/operations/vpn_gateway_peers.py'
WEB, OTHER, GATEWAY_HOSTSIDE = '10.0.3.5', '10.0.3.9', '10.0.3.1'
DRIVER = '''
import datetime as dt, importlib.util, json, sys
spec = importlib.util.spec_from_file_location('peers', sys.argv[1]); peers = importlib.util.module_from_spec(spec); spec.loader.exec_module(peers)
directory, request, offset = sys.argv[2], json.loads(sys.argv[3]), int(sys.argv[4])
gateway = peers.Gateway(state=directory + '/kit-peers.json', keys=directory, now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=offset))
if request == 'reconcile':
    value = gateway.load(); gateway.expire(value) and gateway.save(value); gateway.reconcile(value); print(json.dumps({'ok': True}))
else:
    try:
        print(json.dumps(gateway.handle(request)))
    except peers.Refused as refusal:
        print(json.dumps({'ok': False, 'code': refusal.code}))
'''
LISTEN = '''
import socket, sys, threading
def serve(address, port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((address, port)); s.listen()
    while True:
        c, peer = s.accept(); c.sendall(peer[0].encode()); c.close()
for spec in sys.argv[1:]:
    address, port = spec.split(':'); threading.Thread(target=serve, args=(address, int(port)), daemon=True).start()
threading.Event().wait()
'''
FAILURES = []


def sh(*argv, data=None, check=True):
    done = subprocess.run(argv, input=data, capture_output=True, text=True, timeout=120)
    if check and done.returncode:
        raise RuntimeError('%s: %s' % (' '.join(argv[:6]), done.stderr.strip()[-500:]))
    return done.stdout


def ns(name, *argv, **kwargs):
    return sh('ip', 'netns', 'exec', name, *argv, **kwargs)


def check(label, condition):
    print(('PASS ' if condition else 'FAIL ') + label, flush=True)
    if not condition:
        FAILURES.append(label)


def connect(namespace, host, port):
    """The source address the far side saw, or None when no connection could be made."""
    code = 'import socket,sys\ns=socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=3); print(s.recv(64).decode())'
    done = subprocess.run(['ip', 'netns', 'exec', namespace, 'python3', '-c', code, host, str(port)], capture_output=True, text=True, timeout=30)
    return done.stdout.strip() if done.returncode == 0 else None


def eventually(namespace, host, port, seconds=60):
    """A device whose gateway restarted keeps its old session until it handshakes again, which WireGuard does on its own after some seconds."""
    deadline = time.monotonic() + seconds
    while True:
        found = connect(namespace, host, port)
        if found is not None or time.monotonic() >= deadline:
            return found
        time.sleep(2)


def keypair():
    private = sh('wg', 'genkey').strip()
    return private, sh('wg', 'pubkey', data=private + '\n').strip()


def main():
    work = Path(tempfile.mkdtemp(prefix='kit-vpn-'))
    os.chmod(work, 0o700)
    listeners = []
    for name in ('kitgw', 'kituser1', 'kituser2', 'kithosts'):
        sh('ip', 'netns', 'add', name)
        ns(name, 'ip', 'link', 'set', 'lo', 'up')

    def link(a, a_name, a_address, b, b_name, b_address):
        sh('ip', 'link', 'add', a_name, 'netns', a, 'type', 'veth', 'peer', 'name', b_name, 'netns', b)
        for space, interface, address in ((a, a_name, a_address), (b, b_name, b_address)):
            ns(space, 'ip', 'addr', 'add', address, 'dev', interface)
            ns(space, 'ip', 'link', 'set', interface, 'up')
    link('kitgw', 'user1', '192.0.2.1/30', 'kituser1', 'up0', '192.0.2.2/30')
    link('kitgw', 'user2', '192.0.2.5/30', 'kituser2', 'up0', '192.0.2.6/30')
    link('kitgw', 'inside', GATEWAY_HOSTSIDE + '/24', 'kithosts', 'eth0', WEB + '/24')
    ns('kithosts', 'ip', 'addr', 'add', OTHER + '/24', 'dev', 'eth0')

    # The gateway, from the Kit's own boot template: its interface, runner peer and final DROP rules.
    template = (KIT / 'terraform/modules/shared-access/wireguard-user-data.sh.tftpl').read_text()
    config = template.split('cat > /etc/wireguard/wg0.conf <<CONFIG\n')[1].split('\nCONFIG\n')[0]
    server_private, server_public = keypair()
    runner_private, runner_public = keypair()
    for token, value in (('${server_ip}', '10.200.0.1'), ('${udp_port}', '51820'), ('${mtu}', '1330'), ('${runner_ip}', '10.200.0.2'), ('${network_cidr}', '10.0.0.0/16'),
                         ('$server_key', server_private), ('$runner_public', runner_public), ('$egress_if', 'inside')):
        config = config.replace(token, value)
    (work / 'wg0.conf').write_text(config + '\n')
    (work / 'server.pub').write_text(server_public + '\n')
    (work / 'runner.pub').write_text(runner_public + '\n')
    os.chmod(work / 'wg0.conf', 0o600)
    ns('kitgw', 'sysctl', '-q', '-w', 'net.ipv4.ip_forward=1')
    ns('kitgw', 'wg-quick', 'up', str(work / 'wg0.conf'))
    for space, specs in (('kithosts', [WEB + ':443', WEB + ':22', OTHER + ':443']), ('kitgw', ['10.200.0.1:443', '10.200.0.1:22'])):
        listeners.append(subprocess.Popen(['ip', 'netns', 'exec', space, 'python3', '-c', LISTEN, *specs]))
    time.sleep(1)

    def gateway(request, offset=0):
        output = ns('kitgw', 'python3', '-c', DRIVER, str(PROGRAM), str(work), json.dumps(request), str(offset))
        return json.loads(output.strip().splitlines()[-1])

    def add(person, public, action='add', hours=2):
        return gateway({'action': action, 'environment': 'demo', 'person': person, 'device': 'laptop', 'public_key': public, 'hours': hours,
                        'vpn_cidr': '10.200.0.0/24', 'destinations': [WEB], 'ports': [443], 'requested_by': 'ci'})

    def device(namespace, private, underlay, answer):
        """What a person does with the returned settings: their own private key plus the server key, endpoint, address and allowed hosts."""
        ns(namespace, 'ip', 'link', 'del', 'wg1', check=False)
        (work / (namespace + '.conf')).write_text('[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = %s:51820\nAllowedIPs = %s\nPersistentKeepalive = 5\n'
                                                  % (private, answer['server_public_key'], underlay, '10.200.0.0/24, 10.0.3.0/24'))
        ns(namespace, 'ip', 'link', 'add', 'wg1', 'type', 'wireguard')
        ns(namespace, 'wg', 'setconf', 'wg1', str(work / (namespace + '.conf')))
        ns(namespace, 'ip', 'addr', 'add', answer['address'] + '/32', 'dev', 'wg1')
        ns(namespace, 'ip', 'link', 'set', 'mtu', '1330', 'up', 'dev', 'wg1')
        for route in ('10.200.0.0/24', '10.0.3.0/24'):                # the device routes more than it is allowed: the gateway must be what restricts it
            ns(namespace, 'ip', 'route', 'replace', route, 'dev', 'wg1')

    one_private, one_public = keypair()
    two_private, two_public = keypair()
    first, second = add('asha', one_public), add('binh', two_public)
    check('both registrations accepted with distinct addresses', first['ok'] and second['ok'] and first['address'] != second['address'])
    device('kituser1', one_private, '192.0.2.1', first)
    device('kituser2', two_private, '192.0.2.5', second)
    time.sleep(1)
    check('user 1 reaches the web host on 443, seen from the gateway address', connect('kituser1', WEB, 443) == GATEWAY_HOSTSIDE)
    check('user 2 reaches the web host on 443', connect('kituser2', WEB, 443) == GATEWAY_HOSTSIDE)
    check('port 22 of the web host is refused', connect('kituser1', WEB, 22) is None)
    check('another host of the network is refused', connect('kituser1', OTHER, 443) is None)
    check('the gateway itself is refused', connect('kituser1', '10.200.0.1', 443) is None and connect('kituser1', '10.200.0.1', 22) is None)
    listeners.append(subprocess.Popen(['ip', 'netns', 'exec', 'kituser2', 'python3', '-c', LISTEN, second['address'] + ':443']))
    time.sleep(1)
    check('one user cannot reach another', connect('kituser1', second['address'], 443) is None)

    new_private, new_public = keypair()
    replaced = add('asha', new_public, action='replace')
    check('replacement keeps the address', replaced['ok'] and replaced['address'] == first['address'])
    check('the old key no longer connects', connect('kituser1', WEB, 443) is None)
    device('kituser1', new_private, '192.0.2.1', replaced)
    time.sleep(1)
    check('the new key connects', connect('kituser1', WEB, 443) == GATEWAY_HOSTSIDE)

    ns('kitgw', 'wg-quick', 'down', str(work / 'wg0.conf'))
    ns('kitgw', 'wg-quick', 'up', str(work / 'wg0.conf'))
    device('kituser1', new_private, '192.0.2.1', replaced)
    time.sleep(1)
    check('after a restart of the tunnel nothing personal connects yet', connect('kituser1', WEB, 443) is None)
    check('reconciliation succeeds', gateway('reconcile')['ok'])
    device('kituser1', new_private, '192.0.2.1', replaced)
    time.sleep(1)
    check('reconciliation restores the peer', connect('kituser1', WEB, 443) == GATEWAY_HOSTSIDE)
    check('repeating the reconciliation changes nothing', gateway('reconcile')['ok'] and connect('kituser1', WEB, 443) == GATEWAY_HOSTSIDE and
          ns('kitgw', 'iptables', '-S', 'FORWARD').count('KIT_PEERS') == 1)

    revoked = gateway({'action': 'revoke', 'environment': 'demo', 'person': 'asha', 'device': 'laptop'})
    check('revocation accepted', revoked['ok'] and len(revoked['revoked']) == 1)
    check('a revoked peer no longer connects', connect('kituser1', WEB, 443) is None)
    check('the other user, whose device was left alone through the restart, still connects', eventually('kituser2', WEB, 443) == GATEWAY_HOSTSIDE)
    check('expiry removes access', gateway('reconcile', offset=3)['ok'] and connect('kituser2', WEB, 443) is None)
    runners = ns('kitgw', 'wg', 'show', 'wg0', 'allowed-ips')
    check('only the runner peer remains, untouched', runners.split() == [runner_public, '10.200.0.2/32'])
    check('no personal rule remains', 'ACCEPT' not in ns('kitgw', 'iptables', '-S', 'KIT_PEERS') and 'MASQUERADE' not in ns('kitgw', 'iptables', '-t', 'nat', '-S', 'KIT_PEERS_NAT'))

    for process in listeners:
        process.kill()
    for name in ('kitgw', 'kituser1', 'kituser2', 'kithosts'):
        sh('ip', 'netns', 'del', name, check=False)
    print('%d check(s) failed' % len(FAILURES))
    return 1 if FAILURES else 0


if __name__ == '__main__':
    sys.exit(main())

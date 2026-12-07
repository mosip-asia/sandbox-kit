#!/usr/bin/env python3
"""Personal VPN peers on the shared WireGuard gateway. Runs ON the gateway, as root, from the `SandboxKit-VpnPeers` SSM document.

A person creates a WireGuard keypair on their own device and gives only the public key. This registry assigns each of their devices an address, lets it reach exactly the
web hosts of one environment on TCP 443, and removes it when it expires or is revoked. No private key of a person is ever received, generated or stored here.

State: `/etc/wireguard/kit-peers.json`. The live WireGuard peers, routes and firewall chains are always derived from it by `reconcile`, which is safe to repeat; a
one-minute timer runs it, so expiry and a reboot or restart need no other step. The gateway's own configuration file, the runner peer and peers added by hand are never
touched: only keys this registry added are ever removed, and the rules live in this registry's own chains.

Standard library only. The one request is base64 JSON; the answer is one line of JSON with a fixed refusal code on failure.
"""
import base64
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

STATE = Path('/etc/wireguard/kit-peers.json')
KEYS = Path('/etc/wireguard')
PROGRAM = Path('/usr/local/sbin/kit-vpn-peers')
UNITS = Path('/etc/systemd/system')
INTERFACE = 'wg0'
FIRST_HOST = 10                      # .1 is the gateway, .2 the runner; .3 to .9 stay free for peers added by hand
MAX_PEERS = 100
MAX_RETIRED = 1000
MAX_HOURS = 2160                     # 90 days
PORTS = (443,)
LABEL = re.compile(r'[a-z0-9][a-z0-9-]{0,31}\Z')
KEY = re.compile(r'[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=\Z')
CHAINS = {'filter': ('KIT_PEERS', 'KIT_PEERS_IN'), 'nat': ('KIT_PEERS_NAT',)}
JUMPS = (('filter', 'FORWARD', 'KIT_PEERS'), ('filter', 'INPUT', 'KIT_PEERS_IN'), ('nat', 'POSTROUTING', 'KIT_PEERS_NAT'))
ACTIONS = ('add', 'replace', 'revoke', 'revoke-environment', 'list')


class Refused(ValueError):
    """Carries a fixed code; never a value from the request beyond the labels."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def stamp(value):
    return value.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_stamp(value):
    return dt.datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc)


def valid_key(value):
    if not isinstance(value, str) or not KEY.fullmatch(value):
        return False
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except Exception:
        return False


class Gateway:
    def __init__(self, *, state=STATE, keys=KEYS, run=None, now=None):
        self.state_path, self.keys = Path(state), Path(keys)
        self.run = run or self._run
        self.now = now or dt.datetime.now(dt.timezone.utc)

    @staticmethod
    def _run(argv, data=None):
        done = subprocess.run(argv, input=data, capture_output=True, text=True, timeout=60)
        if done.returncode:
            raise RuntimeError('%s failed' % argv[0])
        return done.stdout

    # ---- state
    def load(self):
        if not self.state_path.exists():
            return {'schema': 1, 'peers': [], 'retired': []}
        value = json.loads(self.state_path.read_text())
        if value.get('schema') != 1 or not isinstance(value.get('peers'), list) or not isinstance(value.get('retired'), list):
            raise Refused('registry_unreadable')
        return value

    def save(self, value):
        temporary = self.state_path.with_name(self.state_path.name + '.new')
        descriptor = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            json.dump(value, stream, sort_keys=True, indent=1)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, self.state_path)

    # ---- the gateway as it is
    def server_key(self):
        return (self.keys / 'server.pub').read_text().strip()

    def own_network(self):
        """(this gateway's tunnel address, the private network it forwards the runner to), read from its boot configuration. A request cannot widen either."""
        text = (self.keys / 'wg0.conf').read_text()
        address = re.search(r'(?m)^Address\s*=\s*([0-9.]+)/32\s*$', text)
        network = re.search(r'-d ([0-9.]+/[0-9]{1,2}) -j ACCEPT', text)
        if not address or not network:
            raise Refused('invalid_scope')
        return ipaddress.ip_address(address.group(1)), ipaddress.ip_network(network.group(1))

    def live(self):
        """{public key: allowed ips} of the running interface."""
        rows = {}
        for line in self.run(['wg', 'show', INTERFACE, 'allowed-ips']).splitlines():
            parts = line.split(None, 1)
            if parts:
                rows[parts[0]] = parts[1].split() if len(parts) > 1 else []
        return rows

    # ---- desired state to live state
    @staticmethod
    def retire(value, keys):
        active = {peer['public_key'] for peer in value['peers']}
        value['retired'] = ([k for k in value['retired'] if k not in keys and k not in active] + [k for k in keys if k not in active])[-MAX_RETIRED:]

    def expire(self, value):
        gone = [peer for peer in value['peers'] if parse_stamp(peer['expires_at']) <= self.now]
        if gone:
            value['peers'] = [peer for peer in value['peers'] if peer not in gone]
            self.retire(value, [peer['public_key'] for peer in gone])
        return gone

    def conflicts(self, value, live):
        """Registry addresses that a peer this registry did not add now holds (someone added it by hand): those peers are left alone, and so is the address."""
        mine = {peer['public_key'] for peer in value['peers']} | set(value['retired'])
        held = set()
        for key, rows in live.items():
            if key not in mine:
                for row in rows:
                    try:
                        block = ipaddress.ip_network(row, strict=False)
                    except ValueError:
                        continue
                    held.update(peer['address'] for peer in value['peers'] if ipaddress.ip_address(peer['address']) in block)
        return held

    def rules(self, value):
        """The complete content of this registry's chains. A peer reaches only its listed hosts and ports, nothing on the gateway itself and no other peer."""
        interfaces, filter_rows, input_rows, nat_rows = {}, [], [], []
        for peer in sorted(value['peers'], key=lambda p: p['address']):
            source = peer['address'] + '/32'
            input_rows.append('-A KIT_PEERS_IN -i %s -s %s -j DROP' % (INTERFACE, source))
            for host in peer['destinations']:
                if host not in interfaces:
                    interfaces[host] = json.loads(self.run(['ip', '-j', 'route', 'get', host]))[0]['dev']
                for port in peer['ports']:
                    filter_rows.append('-A KIT_PEERS -i %s -s %s -d %s/32 -p tcp -m tcp --dport %d -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT' % (INTERFACE, source, host, port))
                    filter_rows.append('-A KIT_PEERS -o %s -d %s -s %s/32 -p tcp -m tcp --sport %d -m conntrack --ctstate ESTABLISHED -j ACCEPT' % (INTERFACE, source, host, port))
                    nat_rows.append('-A KIT_PEERS_NAT -s %s -d %s/32 -o %s -p tcp -m tcp --dport %d -j MASQUERADE' % (source, host, interfaces[host], port))
        return {'filter': filter_rows + input_rows, 'nat': nat_rows}

    def reconcile(self, value=None):
        """Make the running gateway match the registry. Removal comes first, so a failure part way never leaves a removed peer with access."""
        value = self.load() if value is None else value
        active = {peer['public_key'] for peer in value['peers']}
        live = self.live()
        for key in value['retired']:
            if key in live and key not in active:
                addresses = live[key]
                self.run(['wg', 'set', INTERFACE, 'peer', key, 'remove'])
                for address in addresses:
                    if address.endswith('/32') and not any(address == p['address'] + '/32' for p in value['peers']):
                        try:
                            self.run(['ip', 'route', 'del', address, 'dev', INTERFACE])
                        except RuntimeError:
                            pass                                      # already gone
        blocked = self.conflicts(value, live)
        value = dict(value, peers=[peer for peer in value['peers'] if peer['address'] not in blocked])
        rows = self.rules(value)
        for table, chains in CHAINS.items():
            document = ['*' + table] + [':%s - [0:0]' % chain for chain in chains] + rows[table] + ['COMMIT', '']
            self.run(['iptables-restore', '-w', '5', '--noflush'], '\n'.join(document))         # replaces only these chains, atomically per table
        for table, parent, chain in JUMPS:
            try:
                self.run(['iptables', '-w', '5', '-t', table, '-C', parent, '-j', chain])
            except RuntimeError:
                self.run(['iptables', '-w', '5', '-t', table, '-I', parent, '1', '-j', chain])  # ahead of the gateway's final DROP
        for peer in value['peers']:
            self.run(['wg', 'set', INTERFACE, 'peer', peer['public_key'], 'allowed-ips', peer['address'] + '/32'])
            self.run(['ip', 'route', 'replace', peer['address'] + '/32', 'dev', INTERFACE])

    def commit(self, before, after):
        """Save and apply; if applying fails, put the previous registry back and apply that, so a failed request changes nothing that stays."""
        self.save(after)
        try:
            self.reconcile(after)
        except Exception:
            restored = json.loads(json.dumps(before))
            self.retire(restored, [p['public_key'] for p in after['peers'] if p['public_key'] not in {q['public_key'] for q in before['peers']}])
            self.save(restored)
            try:
                self.reconcile(restored)
            except Exception:
                raise Refused('apply_failed_restore_incomplete') from None       # the timer repeats the reconciliation
            raise Refused('apply_failed') from None

    # ---- requests
    def allocate(self, value, network, live):
        taken = {peer['address'] for peer in value['peers']}
        for rows in live.values():
            for row in rows:
                try:
                    block = ipaddress.ip_network(row, strict=False)
                except ValueError:
                    continue
                if block.num_addresses <= 256:
                    taken.update(str(address) for address in block)
        for number in range(FIRST_HOST, network.num_addresses - 1):
            candidate = str(network[number])
            if candidate not in taken:
                return candidate
        raise Refused('no_free_address')

    def validated(self, request):
        action, environment = request.get('action'), request.get('environment')
        if action not in ACTIONS or not isinstance(environment, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,39}', environment):
            raise Refused('invalid_request')
        if action in ('add', 'replace', 'revoke'):
            for field in ('person', 'device'):
                if not isinstance(request.get(field), str) or not LABEL.fullmatch(request[field]):
                    raise Refused('invalid_' + field)
        if action in ('add', 'replace'):
            if not valid_key(request.get('public_key')):
                raise Refused('invalid_public_key')
            hours = request.get('hours')
            if type(hours) is not int or not 1 <= hours <= MAX_HOURS:
                raise Refused('invalid_hours')
            try:
                network = ipaddress.ip_network(request['vpn_cidr'])
                hosts = [ipaddress.ip_address(host) for host in request['destinations']]
                assert network.version == 4 and network.is_private and 24 <= network.prefixlen <= 28
                assert 1 <= len(hosts) <= 8 and len(set(hosts)) == len(hosts)
                assert all(h.version == 4 and h.is_private and not (h.is_loopback or h.is_link_local or h in network) for h in hosts)
                assert request['ports'] and set(request['ports']) <= set(PORTS)
                own, inside = self.own_network()
                assert own == network[1] and all(h in inside for h in hosts)
            except Exception:
                raise Refused('invalid_scope') from None
        return action, environment

    def handle(self, request):
        action, environment = self.validated(request)
        value = self.load()
        expired = self.expire(value)
        if expired:
            self.save(value)
        before = json.loads(json.dumps(value))
        mine = lambda peer: (peer['environment'], peer['person'], peer['device']) == (environment, request.get('person'), request.get('device'))
        answer = {'ok': True, 'action': action, 'environment': environment, 'expired_now': len(expired)}
        if action == 'list':
            self.reconcile(value)
            # Kept small: the command result is cut at 24,000 characters, and a person and device name a peer for every operation.
            answer['peers'] = [{k: p[k] for k in ('person', 'device', 'address', 'expires_at', 'requested_by')}
                               for p in value['peers'] if p['environment'] == environment]
            return answer
        if action in ('revoke', 'revoke-environment'):
            chosen = [p for p in value['peers'] if (mine(p) if action == 'revoke' else p['environment'] == environment)]
            if action == 'revoke' and not chosen:
                raise Refused('no_such_device')
            value['peers'] = [p for p in value['peers'] if p not in chosen]
            self.retire(value, [p['public_key'] for p in chosen])
            # A removal is never rolled back: it stays recorded even if applying it fails, and the timer finishes it.
            self.save(value)
            try:
                self.reconcile(value)
            except Exception:
                raise Refused('revoked_but_not_yet_applied') from None
            answer['revoked'] = [{'person': p['person'], 'device': p['device'], 'address': p['address']} for p in chosen]
            return answer
        key, existing = request['public_key'], next((p for p in value['peers'] if mine(p)), None)
        live = self.live()
        holder = next((p for p in value['peers'] if p['public_key'] == key), None)
        if key == self.server_key() or key == (self.keys / 'runner.pub').read_text().strip() or (holder is not None and not mine(holder)) or (holder is None and key in live and key not in value['retired']):
            raise Refused('public_key_in_use')
        if action == 'add' and existing is not None and existing['public_key'] != key:
            raise Refused('device_exists_use_replace')
        if action == 'replace' and existing is None:
            raise Refused('no_such_device')
        if action == 'replace' and existing['public_key'] == key:
            raise Refused('replacement_needs_a_new_key')
        if existing is None and len(value['peers']) >= MAX_PEERS:
            raise Refused('too_many_peers')
        address = existing['address'] if existing else self.allocate(value, ipaddress.ip_network(request['vpn_cidr']), live)
        peer = {'public_key': key, 'address': address, 'environment': environment, 'person': request['person'], 'device': request['device'],
                'destinations': sorted(request['destinations']), 'ports': sorted(set(request['ports'])), 'requested_by': str(request.get('requested_by', ''))[:64],
                'created_at': existing['created_at'] if existing and existing['public_key'] == key else stamp(self.now),
                'expires_at': stamp(self.now + dt.timedelta(hours=request['hours']))}
        value['peers'] = [p for p in value['peers'] if not mine(p)] + [peer]
        value['retired'] = [k for k in value['retired'] if k != key]
        if existing and existing['public_key'] != key:
            self.retire(value, [existing['public_key']])
        self.commit(before, value)
        answer.update(person=peer['person'], device=peer['device'], address=address, expires_at=peer['expires_at'], destinations=peer['destinations'],
                      ports=peer['ports'], server_public_key=self.server_key(), renewed=bool(existing and existing['public_key'] == key),
                      replaced=bool(existing and existing['public_key'] != key))
        return answer


def install_units(units=UNITS, run=Gateway._run):
    """The one-minute timer (expiry) which also runs at boot (a restart loses the live peers and rules)."""
    service = ('[Unit]\nDescription=Reconcile Sandbox Kit personal VPN peers\nAfter=wg-quick@%s.service\nRequires=wg-quick@%s.service\n\n'
               '[Service]\nType=oneshot\nExecStart=%s reconcile\n' % (INTERFACE, INTERFACE, PROGRAM))
    timer = ('[Unit]\nDescription=Expire and restore Sandbox Kit personal VPN peers\n\n[Timer]\nOnBootSec=20s\nOnUnitActiveSec=60s\nAccuracySec=5s\n\n'
             '[Install]\nWantedBy=timers.target\n')
    changed = False
    for name, text in (('kit-vpn-peers.service', service), ('kit-vpn-peers.timer', timer)):
        path = Path(units) / name
        if not path.exists() or path.read_text() != text:
            path.write_text(text)
            changed = True
    if changed:
        run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', '--now', 'kit-vpn-peers.timer'])


def main(argv=None, *, gateway=None, install=install_units, lock_path='/run/lock/kit-vpn-peers.lock'):
    argv = sys.argv[1:] if argv is None else argv
    os.umask(0o077)
    try:
        with open(lock_path, 'w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            gateway = gateway or Gateway()
            if argv == ['reconcile']:
                value = gateway.load()
                if gateway.expire(value):
                    gateway.save(value)
                gateway.reconcile(value)
                answer = {'ok': True, 'action': 'reconcile'}
            else:
                if len(argv) != 2 or argv[0] != 'handle':
                    raise Refused('invalid_request')
                try:
                    request = json.loads(base64.b64decode(argv[1], validate=True))
                    assert isinstance(request, dict)
                except Exception:
                    raise Refused('invalid_request') from None
                install()
                answer = gateway.handle(request)
    except Refused as refusal:
        print(json.dumps({'ok': False, 'code': refusal.code}))
        return 2
    except Exception as failure:
        print(json.dumps({'ok': False, 'code': 'gateway_error', 'kind': type(failure).__name__}))
        return 1
    print(json.dumps(answer, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

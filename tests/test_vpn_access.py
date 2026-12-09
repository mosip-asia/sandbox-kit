"""Personal VPN access, end to end offline: the runner command, the SSM request and the gateway program against a simulated gateway.

REAL: vpn_access (scope derivation, validation, SSM calls, settings), vpn_gateway_peers (registry, allocation, expiry, rules, rollback), the Kit's machine tables for
both profiles, the workflow, Terraform and IAM sources. SIMULATED: EC2, SSM and the gateway's `wg`, `ip` and `iptables` commands. Reachability is decided from the rules
the program wrote, ahead of the gateway's own final DROP. No real tunnel or packet is involved: that needs a live connection test."""
import copy
import base64
import datetime as dt
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
for folder in ('tests', 'scripts/operations', 'scripts/implementation'):
    sys.path.insert(0, str(KIT / folder))

import kit_environments as ke
import kit_machines
import review_bootstrap
import vpn_access
import vpn_gateway_peers as gateway_program
import workflow_graph

CONFIG = ke.load()
RDI, HACKATHON = ke.reference_identity(CONFIG)['id'], 'hackathon-small'
NOW = dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.timezone.utc)


def key(number):
    """A well-formed WireGuard public key, distinct per number."""
    return base64.b64encode(bytes([number % 256, number // 256]) + bytes(30)).decode()


SERVER, RUNNER, MANUAL = key(1), key(2), key(3)
REPOSITORY = CONFIG['github']['repository']
ACTIONS = {'repository': REPOSITORY, 'ref': 'refs/heads/main'}


class Gateway:
    """The gateway host: the running interface, routes, rule chains and the registry file."""
    def __init__(self, directory):
        self.directory = Path(directory)
        (self.directory / 'server.pub').write_text(SERVER + '\n')
        (self.directory / 'runner.pub').write_text(RUNNER + '\n')
        template = (KIT / 'terraform/modules/shared-access/wireguard-user-data.sh.tftpl').read_text()
        boot = template.split('cat > /etc/wireguard/wg0.conf <<CONFIG\n')[1].split('\nCONFIG\n')[0]
        for token, value in (('${server_ip}', '10.200.0.1'), ('${runner_ip}', '10.200.0.2'), ('${network_cidr}', '10.0.0.0/16')):
            boot = boot.replace(token, value)
        (self.directory / 'wg0.conf').write_text(boot + '\n')
        self.state = self.directory / 'kit-peers.json'
        self.peers = {RUNNER: ['10.200.0.2/32']}
        self.routes, self.chains, self.jumps = set(), {}, set()
        self.now = NOW
        self.fail = None                       # a predicate on argv: the command fails while it is true
        self.commands = []

    def run(self, argv, data=None):
        self.commands.append(argv)
        if self.fail and self.fail(argv):
            raise RuntimeError('%s failed' % argv[0])
        if argv[:3] == ['wg', 'show', 'wg0']:
            return ''.join('%s\t%s\n' % (k, ' '.join(v)) for k, v in self.peers.items())
        if argv[:4] == ['wg', 'set', 'wg0', 'peer']:
            if argv[5] == 'remove':
                self.peers.pop(argv[4], None)
            else:
                self.peers[argv[4]] = [argv[6]]
            return ''
        if argv[:4] == ['ip', '-j', 'route', 'get']:
            return json.dumps([{'dev': 'ens5'}])
        if argv[:3] == ['ip', 'route', 'replace']:
            self.routes.add(argv[3])
            return ''
        if argv[:3] == ['ip', 'route', 'del']:
            self.routes.discard(argv[3])
            return ''
        if argv[0] == 'iptables-restore':
            table, current = None, {}
            for line in data.splitlines():
                if line.startswith('*'):
                    table = line[1:]
                elif line.startswith(':'):
                    current[(table, line[1:].split()[0])] = []
                elif line.startswith('-A'):
                    words = line.split()
                    current[(table, words[1])].append(words[2:])
            self.chains.update(current)
            return ''
        if argv[0] == 'iptables':
            table, operation = argv[argv.index('-t') + 1], argv[argv.index('-t') + 2]
            parent, chain = argv[argv.index('-t') + 3], argv[-1]
            if operation == '-C' and (table, parent, chain) not in self.jumps:
                raise RuntimeError('no such rule')
            if operation == '-I':
                self.jumps.add((table, parent, chain))
            return ''
        if argv[0] == 'systemctl':
            return ''
        raise AssertionError('unexpected command %s' % argv)

    def program(self):
        return gateway_program.Gateway(state=self.state, keys=self.directory, run=self.run, now=self.now)

    def registry(self):
        return json.loads(self.state.read_text()) if self.state.exists() else {'peers': [], 'retired': []}

    def timer(self):
        with mock.patch('sys.stdout', io.StringIO()):
            assert gateway_program.main(['reconcile'], gateway=self.program(), lock_path=str(self.directory / 'lock')) == 0

    def reboot(self):
        self.peers, self.routes, self.chains, self.jumps = {RUNNER: ['10.200.0.2/32']}, set(), {}, set()

    def reaches(self, public_key, host, port):
        """Whether a packet from this peer to host:port is forwarded: a live peer, and a rule in the jumped-to chain. The gateway's own rules drop everything else."""
        if public_key not in self.peers or ('filter', 'FORWARD', 'KIT_PEERS') not in self.jumps:
            return False
        source = self.peers[public_key][0]
        for rule in self.chains.get(('filter', 'KIT_PEERS'), []):
            option = {rule[i]: rule[i + 1] for i in range(0, len(rule) - 1) if rule[i].startswith('-')}
            if (option.get('-s') == source and option.get('-d') == host + '/32' and option.get('--dport') == str(port) and option.get('-j') == 'ACCEPT' and
                    source[:-3] + '/32' in self.routes | {source}):
                return True
        return False


PIN = {'version': '2', 'hash': 'ab' * 32}                # what the document reconcile verified and passed on


class Cloud:
    """EC2 as the Kit's machine tables would create it, and SSM delivering the document's one parameter to the gateway program."""
    def __init__(self, gateway, environments=(RDI, HACKATHON)):
        self.gateway, self.rows, self.sent, self.results, self.pins = gateway, [], [], {}, []
        self.pending, self.missing_first, self.send_fails, self.never, self.send_fails_pinned = 0, 0, False, False, False
        number = 10
        for environment in environments:
            env = ke.environment(environment, CONFIG)
            for group, row in sorted(kit_machines.environment_vms(env['profile'], env['size']).items()):
                for index in range(1, int(row['count']) + 1):
                    number += 1
                    self.rows.append(self.row('i-%04d' % number, '%s-%s-%d' % (environment, group, index), '10.0.3.%d' % number, KitEnvironment=environment))
        base = ke.shared_identifiers(CONFIG)['id']
        self.rows.append(self.row('i-gateway', 'gateway', '10.0.1.4', public='203.0.113.7', KitRole='wireguard', KitSharedBase=base))

    @staticmethod
    def row(identity, name, address, public=None, state='running', **tags):
        value = {'InstanceId': identity, 'PrivateIpAddress': address, 'State': {'Name': state},
                 'Tags': [{'Key': k, 'Value': v} for k, v in dict(tags, Name=name).items()]}
        if public:
            value['PublicIpAddress'] = public
        return value

    def address(self, name):
        return next(r['PrivateIpAddress'] for r in self.rows if {t['Key']: t['Value'] for t in r['Tags']}['Name'] == name)

    def __call__(self, *arguments):
        if arguments[:2] == ('ec2', 'describe-instances'):
            wanted = [a for a in arguments if a.startswith('Name=tag:')]
            def matches(row):
                tags = {t['Key']: t['Value'] for t in row['Tags']}
                return all(tags.get(f.split(',')[0].split(':', 1)[1]) == f.split('Values=')[1] for f in wanted)
            return {'Reservations': [{'Instances': [r for r in self.rows if matches(r)]}]}
        if arguments[:2] == ('ssm', 'send-command'):
            if self.send_fails:
                raise RuntimeError('AccessDenied')
            if self.send_fails_pinned and '--document-hash' in arguments:
                error = RuntimeError('rejected')
                error.detail = 'An error occurred (InvalidDocument): the document hash does not match'
                raise error
            self.pins.append({name: arguments[arguments.index('--document-' + name) + 1] for name in ('version', 'hash', 'hash-type') if '--document-' + name in arguments})
            parameters = json.loads(arguments[arguments.index('--parameters') + 1])
            encoded = parameters['Request'][0]
            self.sent.append((arguments[arguments.index('--document-name') + 1], arguments[arguments.index('--instance-ids') + 1], encoded))
            with mock.patch('sys.stdout', io.StringIO()) as output:
                code = gateway_program.main(['handle', encoded], gateway=self.gateway.program(), install=lambda: None, lock_path=str(self.gateway.directory / 'lock'))
            number = 'c%d' % len(self.sent)
            self.results[number] = {'Status': 'Success' if code == 0 else 'Failed', 'StandardOutputContent': output.getvalue()}
            return {'Command': {'CommandId': number}}
        if arguments[:2] == ('ssm', 'get-command-invocation'):
            if self.missing_first:
                self.missing_first -= 1
                error = RuntimeError('missing')
                error.detail = 'An error occurred (InvocationDoesNotExist)'
                raise error
            if self.pending or self.never:
                self.pending = max(0, self.pending - 1)
                return {'Status': 'InProgress'}
            return self.results[arguments[arguments.index('--command-id') + 1]]
        raise AssertionError(arguments)


class Case(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.directory)
        self.gateway = Gateway(self.directory)
        self.cloud = Cloud(self.gateway)

    def request(self, operation='add', environment=HACKATHON, person='asha', device='laptop', public_key=None, hours='24', **extra):
        public_key = key(100) if public_key is None and operation in ('add', 'replace') else public_key or ''
        if operation in ('add', 'replace'):
            extra.setdefault('document', PIN)
        return vpn_access.run(operation, environment, person=person, device=device, public_key=public_key, hours=hours, requested_by='operator',
                              config=CONFIG, aws=self.cloud, actions=ACTIONS, sleep=lambda seconds: None, **extra)

    def refused(self, code, **kwargs):
        before = self.gateway.registry()
        with self.assertRaises(vpn_access.AccessRefused) as caught:
            self.request(**kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(self.gateway.registry()['peers'], before['peers'])
        return caught.exception

    def web(self, environment):
        return [self.cloud.address(name) for name in vpn_access.web_host_names(environment, CONFIG)]


class Registration(Case):
    def test_each_profile_reaches_exactly_its_web_hosts_on_https(self):
        self.assertEqual(vpn_access.web_host_names(HACKATHON, CONFIG), ['hackathon-small-main-support-1'])
        self.assertEqual(vpn_access.web_host_names(RDI, CONFIG), [RDI + '-main-support-1', RDI + '-observ-support-1'])
        for number, environment in enumerate((HACKATHON, RDI), 100):
            answer, endpoint = self.request(environment=environment, person='p%d' % number, public_key=key(number))
            self.assertEqual((sorted(answer['destinations']), answer['ports'], endpoint), (sorted(self.web(environment)), [443], '203.0.113.7'))
            summary = vpn_access.summary(answer, environment, CONFIG, endpoint)
            if CONFIG['environments'][environment].get('public_access', {}).get('applications'):
                support = self.cloud.address(environment + '-main-support-1')
                domain = ke.environment(environment, CONFIG)['domain']
                self.assertIn(f'{support} register.{domain} iam.{domain}', summary)
                self.assertIn('device hosts file', summary)
                self.assertIn('does not route DNS queries to a VPC resolver', summary)
                self.assertIn('Without these entries', summary)
                self.assertIn('public listener when published', summary)
                self.assertNotIn('VPN DNS override', summary)
                for destination in answer['destinations']:
                    self.assertEqual(self.gateway.reaches(key(number), destination, 53), False)
            else:
                self.assertNotIn('VPN DNS override', summary)
            every = [r['PrivateIpAddress'] for r in self.cloud.rows]
            for host in every:
                for port in (22, 80, 443, 5433, 6443, 9345):
                    self.assertEqual(self.gateway.reaches(key(number), host, port), host in self.web(environment) and port == 443, (environment, host, port))
        self.assertEqual(self.gateway.peers[RUNNER], ['10.200.0.2/32'])
        self.assertIn(('filter', 'INPUT', 'KIT_PEERS_IN'), self.gateway.jumps)
        drops = self.gateway.chains[('filter', 'KIT_PEERS_IN')]
        self.assertEqual([r[-1] for r in drops], ['DROP', 'DROP'])                   # nothing on the gateway itself

    def test_two_users_and_two_devices_get_their_own_addresses_and_cannot_reach_each_other(self):
        first, _ = self.request(person='asha', public_key=key(100))
        second, _ = self.request(person='binh', public_key=key(101))
        third, _ = self.request(person='asha', device='phone', public_key=key(102))
        self.assertEqual([first['address'], second['address'], third['address']], ['10.200.0.10', '10.200.0.11', '10.200.0.12'])
        for peer, other in ((key(100), second['address']), (key(101), first['address'])):
            self.assertFalse(self.gateway.reaches(peer, other, 443))
        self.assertEqual(len([r for r in self.gateway.chains[('nat', 'KIT_PEERS_NAT')]]), 3)

    def test_the_settings_hold_no_private_key_and_name_the_expiry_endpoint_and_scope(self):
        answer, endpoint = self.request()
        text = vpn_access.summary(answer, HACKATHON, CONFIG, endpoint)
        self.assertIn('Expires **2026-12-02T12:00:00Z**', text)
        block = text.split('```ini\n')[1].split('\n```')[0]
        self.assertIn('Address = 10.200.0.10/32', block)
        self.assertIn('Endpoint = 203.0.113.7:%d' % CONFIG['network']['udp_port'], block)
        self.assertIn('PublicKey = ' + SERVER, block)
        self.assertIn('AllowedIPs = %s/32' % self.web(HACKATHON)[0], block)
        self.assertEqual([line for line in block.splitlines() if 'PrivateKey' in line and not line.startswith('#')], [])
        self.assertNotIn('genkey', Path(gateway_program.__file__).read_text())
        self.assertNotIn('server.key', Path(gateway_program.__file__).read_text())

    def test_peers_added_by_hand_and_reserved_addresses_are_never_taken_or_touched(self):
        self.gateway.peers[MANUAL] = ['10.200.0.10/32']
        self.gateway.peers[key(4)] = ['10.200.0.11/32', '10.200.0.12/31']
        answer, _ = self.request()
        self.assertEqual(answer['address'], '10.200.0.14')
        self.request(operation='revoke')
        self.assertEqual((self.gateway.peers[MANUAL], self.gateway.peers[RUNNER]), (['10.200.0.10/32'], ['10.200.0.2/32']))

    def test_an_address_someone_later_takes_by_hand_is_left_to_them(self):
        answer, _ = self.request(public_key=key(100))
        self.gateway.peers[MANUAL] = [answer['address'] + '/32']
        self.gateway.peers.pop(key(100))                                   # the interface gives an address to one peer
        self.gateway.timer()
        self.assertEqual(self.gateway.peers[MANUAL], [answer['address'] + '/32'])
        self.assertNotIn(key(100), self.gateway.peers)
        self.assertEqual(self.gateway.chains[('filter', 'KIT_PEERS')], [])           # and the hand-added peer gains nothing

    def test_the_largest_possible_listing_fits_in_one_command_result(self):
        rows = [{'person': 'p' * 32, 'device': 'd' * 32, 'address': '10.200.0.253', 'expires_at': '2026-12-02T12:00:00Z', 'requested_by': 'r' * 39}] * gateway_program.MAX_PEERS
        self.assertLess(len(json.dumps({'ok': True, 'action': 'list', 'environment': 'e' * 40, 'expired_now': 100, 'peers': rows}, sort_keys=True)), 23500)

    def test_a_key_belongs_to_one_device_only(self):
        self.request(public_key=key(100))
        for kwargs in ({'person': 'binh', 'public_key': key(100)}, {'person': 'binh', 'public_key': SERVER}, {'person': 'binh', 'public_key': RUNNER},
                       {'person': 'binh', 'environment': RDI, 'public_key': key(100)}):
            self.refused('public_key_in_use', **kwargs)
        self.gateway.peers[MANUAL] = ['10.200.0.3/32']
        self.refused('public_key_in_use', person='binh', public_key=MANUAL)
        self.refused('device_exists_use_replace', public_key=key(101))

    def test_adding_the_same_key_again_extends_it_at_the_same_address(self):
        first, _ = self.request(hours='1')
        self.gateway.now = NOW + dt.timedelta(minutes=30)
        again, _ = self.request(hours='48')
        self.assertEqual((again['address'], again['renewed'], again['expires_at']), (first['address'], True, '2026-12-03T12:30:00Z'))
        self.assertEqual(len(self.gateway.registry()['peers']), 1)

    def test_addresses_run_out_cleanly(self):
        with mock.patch.object(gateway_program, 'FIRST_HOST', 253):
            self.request(person='asha', public_key=key(100))
            self.request(person='binh', public_key=key(101))
            self.refused('no_free_address', person='chen', public_key=key(102))


class Lifecycle(Case):
    def test_replacing_a_device_keeps_the_address_and_removes_the_old_key_at_once(self):
        first, _ = self.request(public_key=key(100))
        host = self.web(HACKATHON)[0]
        answer, _ = self.request(operation='replace', public_key=key(200))
        self.assertEqual((answer['address'], answer['replaced']), (first['address'], True))
        self.assertNotIn(key(100), self.gateway.peers)
        self.assertEqual((self.gateway.reaches(key(100), host, 443), self.gateway.reaches(key(200), host, 443)), (False, True))
        self.refused('replacement_needs_a_new_key', operation='replace', public_key=key(200))
        self.refused('no_such_device', operation='replace', device='tablet', public_key=key(201))
        self.request(person='binh', public_key=key(100))                       # a retired key may be registered again, as a new peer
        self.assertIn(key(100), self.gateway.peers)

    def test_revocation_removes_one_device_and_leaves_the_others(self):
        self.request(person='asha', public_key=key(100))
        self.request(person='binh', public_key=key(101))
        host = self.web(HACKATHON)[0]
        answer, _ = self.request(operation='revoke', person='asha', public_key='')
        self.assertEqual([row['person'] for row in answer['revoked']], ['asha'])
        self.assertEqual((self.gateway.reaches(key(100), host, 443), self.gateway.reaches(key(101), host, 443)), (False, True))
        self.assertNotIn('10.200.0.10/32', self.gateway.routes)
        self.refused('no_such_device', operation='revoke', person='asha')

    def test_revoking_an_environment_leaves_the_other_environments_peers(self):
        self.request(person='asha', public_key=key(100))
        self.request(person='binh', environment=RDI, public_key=key(101))
        self.cloud.rows = [r for r in self.cloud.rows if r['InstanceId'] == 'i-gateway']             # the environments are already destroyed
        answer, _ = self.request(operation='revoke-environment', person='', device='')
        self.assertEqual([row['person'] for row in answer['revoked']], ['asha'])
        self.assertEqual((key(100) in self.gateway.peers, key(101) in self.gateway.peers), (False, True))
        listed, _ = self.request(operation='list', environment=RDI, person='', device='')
        self.assertEqual([row['person'] for row in listed['peers']], ['binh'])
        self.assertIn('binh', vpn_access.summary(listed, RDI, CONFIG))

    def test_access_ends_at_expiry_by_the_timer_without_anyone_asking(self):
        self.request(person='asha', public_key=key(100), hours='1')
        self.request(person='binh', public_key=key(101), hours='168')
        host = self.web(HACKATHON)[0]
        self.gateway.now = NOW + dt.timedelta(minutes=59)
        self.gateway.timer()
        self.assertTrue(self.gateway.reaches(key(100), host, 443))
        self.gateway.now = NOW + dt.timedelta(hours=1)
        self.gateway.timer()
        self.assertEqual((self.gateway.reaches(key(100), host, 443), self.gateway.reaches(key(101), host, 443)), (False, True))
        self.assertNotIn(key(100), self.gateway.peers)
        answer, _ = self.request(person='chen', public_key=key(102))
        self.assertEqual(answer['address'], '10.200.0.10')                       # the expired address is free again

    def test_a_restart_of_the_gateway_restores_current_peers_only(self):
        self.request(person='asha', public_key=key(100), hours='1')
        self.request(person='binh', public_key=key(101))
        self.gateway.reboot()
        self.gateway.now = NOW + dt.timedelta(hours=2)
        self.gateway.timer()
        host = self.web(HACKATHON)[0]
        self.assertEqual((key(100) in self.gateway.peers, self.gateway.reaches(key(101), host, 443)), (False, True))


class Failures(Case):
    def test_a_failure_while_applying_leaves_no_access_behind_and_no_record(self):
        self.request(person='binh', public_key=key(101))
        host = self.web(HACKATHON)[0]
        # the second one fails after the new key is already live: the restore has to remove it
        for number, broken in enumerate((lambda a: a[0] == 'iptables-restore', lambda a: a[:4] == ['ip', 'route', 'replace', '10.200.0.11/32'],
                                         lambda a: a[:5] == ['wg', 'set', 'wg0', 'peer', key(100)] and 'allowed-ips' in a)):
            once = {'left': 1}

            def fail(argv, broken=broken, once=once):
                if broken(argv) and once['left']:
                    once['left'] -= 1
                    return True
                return False
            self.gateway.fail = fail
            self.refused('apply_failed', person='asha', public_key=key(100))
            self.gateway.fail = None
            self.assertFalse(self.gateway.reaches(key(100), host, 443), number)
            self.assertNotIn(key(100), self.gateway.peers, number)
            self.assertTrue(self.gateway.reaches(key(101), host, 443), number)

    def test_a_failed_replacement_keeps_the_old_key_working(self):
        self.request(public_key=key(100))
        host = self.web(HACKATHON)[0]
        self.gateway.fail = lambda a: a[:5] == ['wg', 'set', 'wg0', 'peer', key(200)] and 'allowed-ips' in a
        self.refused('apply_failed', operation='replace', public_key=key(200))
        self.gateway.fail = None
        self.assertEqual((self.gateway.reaches(key(100), host, 443), self.gateway.reaches(key(200), host, 443)), (True, False))

    def test_when_the_restore_also_fails_it_says_so_and_the_timer_finishes_it(self):
        self.gateway.fail = lambda a: a[0] == 'iptables-restore'
        self.refused('apply_failed_restore_incomplete', public_key=key(100))
        self.gateway.fail = None
        self.gateway.timer()
        self.assertNotIn(key(100), self.gateway.peers)
        self.assertEqual(self.gateway.registry()['peers'], [])

    def test_a_revocation_is_never_undone_by_a_failure_to_apply_it(self):
        self.request(public_key=key(100))
        self.gateway.fail = lambda a: a[0] == 'iptables-restore'
        with self.assertRaises(vpn_access.AccessRefused) as caught:
            self.request(operation='revoke')
        self.assertEqual(caught.exception.code, 'revoked_but_not_yet_applied')
        self.assertEqual(self.gateway.registry()['peers'], [])
        self.assertNotIn(key(100), self.gateway.peers)                           # the key was removed before the failing step
        self.gateway.fail = None
        self.gateway.timer()
        self.assertEqual(self.gateway.chains[('filter', 'KIT_PEERS')], [])

    def test_an_unreadable_registry_changes_nothing(self):
        self.request(public_key=key(100))
        self.gateway.state.write_text('{"schema": 7}')
        with self.assertRaises(vpn_access.AccessRefused) as caught:
            self.request(person='binh', public_key=key(101))
        self.assertEqual(caught.exception.code, 'registry_unreadable')
        self.assertEqual(self.gateway.state.read_text(), '{"schema": 7}')

    def test_ninety_days_is_the_longest_registration_and_the_config_check_agrees(self):
        self.assertEqual((gateway_program.MAX_HOURS, ke.vpn_max_hours()), (2160, 2160))
        answer, _ = self.request(hours='2160')
        self.assertEqual(answer['expires_at'], '2027-03-01T12:00:00Z')
        for hours, accepted in ((2160, True), (2161, False)):
            configured = copy.deepcopy(CONFIG)
            configured['access']['personal_vpn_expiry_hours'] = hours
            self.assertEqual(not [p for p in ke.check(configured) if 'personal_vpn_expiry_hours' in p], accepted)

    def test_empty_duration_uses_the_single_config_and_missing_duration_refuses(self):
        configured = copy.deepcopy(CONFIG)
        configured['access']['personal_vpn_expiry_hours'] = 37
        answer, _ = vpn_access.run('add', HACKATHON, person='asha', device='laptop', public_key=key(100), hours='',
                                   requested_by='operator', config=configured, aws=self.cloud, actions=ACTIONS, sleep=lambda _: None, document=PIN)
        self.assertEqual(answer['expires_at'], '2026-12-03T01:00:00Z')
        missing = copy.deepcopy(CONFIG)
        missing['access'].pop('personal_vpn_expiry_hours', None)
        with self.assertRaises(vpn_access.AccessRefused):
            vpn_access.run('add', HACKATHON, person='binh', device='laptop', public_key=key(101), hours='',
                           requested_by='operator', config=missing, aws=self.cloud, actions=ACTIONS, sleep=lambda _: None, document=PIN)

    def test_invalid_inputs_are_refused_before_anything_reaches_the_gateway(self):
        cases = [('invalid_public_key', {'public_key': value}) for value in ('', 'abc', key(5)[:-1], key(5) + '=', 'A' * 44, key(5) + '\nExtra', "'; rm -rf / #")]
        cases += [('invalid_hours', {'hours': value}) for value in ('0', str(gateway_program.MAX_HOURS + 1), '-1', '1.5', 'a')]
        cases += [('invalid_person', {'person': value}) for value in ('', 'A Person', 'a' * 33, 'a;b', '-a')]
        cases += [('invalid_device', {'device': value}) for value in ('', 'My Laptop', '../x')]
        cases += [('configuration', {'environment': 'nope'}), ('invalid_request', {'operation': 'shell'})]
        for code, kwargs in cases:
            self.refused(code, **kwargs)
        for actions in ({'repository': 'other/repo', 'ref': 'refs/heads/main'}, {'repository': REPOSITORY, 'ref': 'refs/heads/dev'}):
            with self.assertRaises(vpn_access.AccessRefused):
                vpn_access.run('add', HACKATHON, person='a', device='b', public_key=key(9), hours='1', config=CONFIG, aws=self.cloud, actions=actions, document=PIN)
        self.assertEqual(self.cloud.sent, [])

    def test_a_registration_without_the_verified_document_is_refused_before_anything_is_sent(self):
        for operation in ('add', 'replace'):
            for pin in (None, {}, {'version': '', 'hash': PIN['hash']}, {'version': '2', 'hash': 'xyz'}, {'version': 'latest', 'hash': PIN['hash']}, {'version': '2', 'hash': 'AB' * 32}):
                self.refused('shared_base_stale', operation=operation, document=pin)
        self.assertEqual(self.cloud.sent, [])

    def test_add_and_replace_name_the_verified_version_and_hash_and_list_and_revoke_do_not(self):
        self.request()
        self.request(operation='replace', public_key=key(101))
        self.assertEqual(self.cloud.pins, [{'version': '2', 'hash': PIN['hash'], 'hash-type': 'Sha256'}] * 2)
        self.request(operation='list', person='', device='')
        self.request(operation='revoke', person='asha', device='laptop')
        self.assertEqual(self.cloud.pins[2:], [{}, {}])                                  # peers can always be listed and revoked, whatever the document

    def test_a_document_that_moved_after_the_check_is_reported_as_stale_not_as_an_unreachable_gateway(self):
        self.cloud.send_fails_pinned = True
        self.refused('shared_base_stale')
        self.assertIn('SandboxKit-VpnPeers', vpn_access.MESSAGES['shared_base_stale'])
        self.assertNotIn('shared_base_stale', str(self.gateway.registry()))

    def test_the_gateway_validates_every_request_again(self):
        good = {'action': 'add', 'environment': HACKATHON, 'person': 'a', 'device': 'b', 'public_key': key(9), 'hours': 1, 'vpn_cidr': '10.200.0.0/24',
                'destinations': ['10.0.3.5'], 'ports': [443]}
        for edit in ({'destinations': ['8.8.8.8']}, {'destinations': ['127.0.0.1']}, {'destinations': ['10.200.0.2']}, {'destinations': []},
                     {'destinations': ['10.0.3.5/24']}, {'ports': [22]}, {'ports': [443, 22]}, {'ports': []}, {'vpn_cidr': '0.0.0.0/0'}, {'vpn_cidr': '10.0.0.0/8'}):
            with self.assertRaises(gateway_program.Refused, msg=edit):
                self.gateway.program().handle(dict(good, **edit))
        # the gateway's own network and tunnel address bound every request, whatever the sender says
        for edit in ({'destinations': ['10.1.0.5']}, {'destinations': ['192.168.1.5']}, {'vpn_cidr': '10.0.1.0/24'}, {'vpn_cidr': '10.201.0.0/24'}):
            with self.assertRaises(gateway_program.Refused, msg=edit):
                self.gateway.program().handle(dict(good, **edit))
        for edit in ({'hours': True}, {'hours': gateway_program.MAX_HOURS + 1}, {'person': None}, {'public_key': 5}, {'action': 'x'}, {'environment': 'a b'}):
            with self.assertRaises(gateway_program.Refused, msg=edit):
                self.gateway.program().handle(dict(good, **edit))
        for argument in ('!!!', base64.b64encode(b'[]').decode()):
            with mock.patch('sys.stdout', io.StringIO()) as output:
                code = gateway_program.main(['handle', argument], gateway=self.gateway.program(), install=lambda: None, lock_path=str(self.gateway.directory / 'lock'))
            self.assertEqual((code, json.loads(output.getvalue())['code']), (2, 'invalid_request'))
        self.assertEqual(self.gateway.registry()['peers'], [])

    def test_an_environment_that_is_not_fully_there_gives_no_access(self):
        observation = RDI + '-observ-support-1'
        self.cloud.rows = [r for r in self.cloud.rows if {t['Key']: t['Value'] for t in r['Tags']}['Name'] != observation]
        self.refused('environment_not_deployed', environment=RDI)
        self.cloud.rows = [r for r in self.cloud.rows if r['InstanceId'] == 'i-gateway']
        self.refused('environment_not_deployed')
        self.cloud.rows = []
        self.refused('environment_not_deployed')
        with self.assertRaises(vpn_access.AccessRefused) as caught:
            self.request(operation='list', person='', device='')
        self.assertEqual(caught.exception.code, 'gateway_not_found')

    def test_ssm_delays_are_waited_for_and_failures_are_reported(self):
        self.cloud.missing_first, self.cloud.pending = 2, 3
        self.assertTrue(self.request()[0]['ok'])
        self.cloud.send_fails = True
        self.refused('gateway_unreachable', person='binh', public_key=key(101))
        self.cloud.send_fails, self.cloud.never = False, True
        with self.assertRaises(vpn_access.AccessRefused) as caught:
            self.request(operation='list', person='', device='')
        self.assertEqual(caught.exception.code, 'gateway_unreachable')

    def test_the_command_writes_the_summary_and_cleanup_after_a_destroy_never_fails_the_run(self):
        env = {'KIT_PERSON': 'asha', 'KIT_DEVICE': 'laptop', 'KIT_PUBLIC_KEY': key(100), 'KIT_HOURS': '8', 'GITHUB_ACTOR': 'operator', 'KIT_DOCUMENT_VERSION': PIN['version'], 'KIT_DOCUMENT_HASH': PIN['hash'],
               'GITHUB_REPOSITORY': REPOSITORY, 'GITHUB_REF': 'refs/heads/main', 'GITHUB_STEP_SUMMARY': str(Path(self.directory, 'summary'))}
        real_sleep = vpn_access.ask_gateway

        def ask(instance, request, aws, **kwargs):
            return real_sleep(instance, request, aws, sleep=lambda seconds: None, document=kwargs.get('document'))
        with mock.patch.dict(os.environ, env), mock.patch.object(vpn_access, 'aws_cli', return_value=self.cloud), mock.patch.object(vpn_access, 'ask_gateway', ask), \
                mock.patch('sys.stdout', io.StringIO()) as output, mock.patch('sys.stderr', io.StringIO()) as errors:
            self.assertEqual(vpn_access.main(['--operation', 'add', '--environment', HACKATHON]), 0)
            self.assertIn('Address = 10.200.0.10/32', Path(self.directory, 'summary').read_text())
            self.cloud.send_fails = True
            self.assertEqual(vpn_access.main(['--operation', 'revoke', '--environment', HACKATHON]), 1)
            self.assertIn('gateway_unreachable', errors.getvalue())
            self.assertEqual(vpn_access.main(['--operation', 'revoke-environment', '--environment', HACKATHON, '--best-effort']), 0)
            self.assertIn('::warning', output.getvalue())


class Wiring(unittest.TestCase):
    def test_peer_changes_check_lifecycle_before_aws_but_cleanup_stays_available(self):
        workflow = workflow_graph.load(KIT / '.github/workflows/sandbox-kit-personal-vpn.yml')
        self.assertEqual(workflow['permissions']['actions'], 'read')
        steps = workflow['jobs']['vpn_access']['steps']
        gate = next(i for i, step in enumerate(steps) if step.get('name') == 'Refuse peer changes during lifecycle activity')
        self.assertIn("inputs.operation == 'add'", steps[gate]['if'])
        self.assertIn("inputs.operation == 'replace'", steps[gate]['if'])
        self.assertNotIn('revoke', steps[gate]['if'])
        self.assertIn('app_run_precheck.py', steps[gate]['run'])
        self.assertLess(gate, next(i for i, step in enumerate(steps) if step.get('name') == 'Resolve registered AWS identity'))

    def test_config_driven_workflow_keeps_the_existing_security_and_has_no_expiry_input(self):
        text = (KIT / '.github/workflows/sandbox-kit-personal-vpn.yml').read_text()
        self.assertIn('./.github/actions/verify-authorized-actor', text)
        self.assertIn('scripts/operations/vpn_access.py', text)
        self.assertNotIn('KIT_HOURS:', text)
        self.assertNotIn('      hours:', text)
        self.assertIn('sandbox-kit-vpn-${{ github.repository }}', text)

    def test_the_workflow_checks_the_operator_and_never_places_an_input_inside_a_script(self):
        workflow = workflow_graph.load(KIT / '.github/workflows/sandbox-kit-personal-vpn.yml')
        steps = workflow['jobs']['vpn_access']['steps']
        self.assertEqual(steps[1]['uses'], './.github/actions/verify-authorized-actor')
        for step in steps:
            self.assertNotIn('${{ inputs.', step.get('run', ''))
        triggers = workflow.get('on', workflow.get('true'))
        self.assertEqual(set(triggers), {'workflow_dispatch', 'workflow_call'})
        self.assertEqual(triggers['workflow_dispatch']['inputs']['operation']['options'], list(gateway_program.ACTIONS))
        self.assertIn('NEVER paste a private key', triggers['workflow_dispatch']['inputs']['public_key']['description'])
        self.assertEqual(workflow['concurrency']['cancel-in-progress'], False)

    def test_the_document_carries_the_one_program_and_only_a_base64_parameter(self):
        terraform = (KIT / 'terraform/modules/shared-access/vpn-peers.tf').read_text()
        self.assertIn('file("${path.module}/../../../scripts/operations/vpn_gateway_peers.py")', terraform)
        self.assertIn('name            = "%s"' % vpn_access.DOCUMENT, terraform)
        program = Path(gateway_program.__file__).read_text()
        self.assertNotIn('{{', program)                                  # SSM would substitute it
        self.assertNotIn('KIT_VPN_PROGRAM', program)
        self.assertTrue(program.startswith('#!/usr/bin/env python3\n'))
        self.assertLess(len(program), 40000)                             # a document holds at most 64 KB
        pattern = re.search(r'allowedPattern = "([^"]+)"', terraform).group(1)
        largest = {'action': 'add', 'environment': 'e' * 40, 'person': 'p' * 32, 'device': 'd' * 32, 'public_key': key(1), 'hours': 168, 'vpn_cidr': '255.255.255.0/28',
                   'destinations': ['10.255.255.%d' % n for n in range(240, 248)], 'ports': [443], 'requested_by': 'x' * 39}
        self.assertRegex(base64.b64encode(json.dumps(largest, sort_keys=True, separators=(',', ':')).encode()).decode(), pattern.replace('^', r'\A').replace('$', r'\Z'))

    def test_the_shared_access_reviewer_accepts_only_the_committed_program_in_the_document(self):
        import review_shared_access as reviewer
        program = Path(gateway_program.__file__).read_text()
        terraform = (KIT / 'terraform/modules/shared-access/vpn-peers.tf').read_text()
        literals = re.findall(r'"((?:set -eu|umask 077|cat > [^"]+|KIT_VPN_PROGRAM|chmod 700 [^"]+|mv [^"]+|/usr/local/sbin/kit-vpn-peers handle [^"]+))"', terraform)
        self.assertEqual(len(literals), 7)
        document = {'name': vpn_access.DOCUMENT, 'document_type': 'Command', 'content': json.dumps({
            'parameters': {'Request': {'allowedPattern': '^[A-Za-z0-9+/=]+$', 'maxChars': 4000}},
            'mainSteps': [{'action': 'aws:runShellScript', 'inputs': {'runCommand': literals[:3] + program.split('\n') + literals[3:]}}]})}
        self.assertIsNone(reviewer.vpn_document_problem(document, program))
        self.assertIsNotNone(reviewer.vpn_document_problem(document, program + '# changed'))
        self.assertIsNotNone(reviewer.vpn_document_problem(dict(document, name='Other'), program))

    def test_the_bootstrap_grants_exactly_what_the_reviewer_accepts(self):
        terraform = (KIT / 'terraform/bootstrap/vpn-access-policy.tf').read_text()
        statements = review_bootstrap.vpn_access_statements('R', 'A', 'B')
        self.assertEqual([row['Sid'] for row in statements], re.findall(r'Sid\s*=\s*"(\w+)"', terraform))
        self.assertEqual(sorted(set(re.findall(r'"(ssm:\w+)"', terraform))), ['ssm:GetCommandInvocation', 'ssm:SendCommand'])
        self.assertIn('document/%s"' % vpn_access.DOCUMENT, terraform)
        self.assertEqual(review_bootstrap.vpn_access_policy_problems({'Statement': statements}, 'R', 'A', 'B'), [])
        wider = json.loads(json.dumps(statements))
        wider[0]['Resource'] = 'arn:aws:ssm:R:A:document/*'
        self.assertTrue(review_bootstrap.vpn_access_policy_problems({'Statement': wider}, 'R', 'A', 'B'))

    def test_a_released_deployments_peers_are_removed_by_the_release_job_without_ever_changing_its_result(self):
        steps = workflow_graph.load(KIT / '.github/workflows/sandbox-kit-chain-abandon.yml')['jobs']['abandon']['steps']
        runs = [step.get('run', '') for step in steps]
        release = next(n for n, run in enumerate(runs) if 'chain_abandon.py' in run)
        cleanup = next(n for n, run in enumerate(runs) if 'vpn_access.py' in run)
        self.assertLess(release, cleanup)
        self.assertEqual((steps[cleanup]['if'], steps[cleanup]['continue-on-error']), ('success()', True))
        self.assertIn('--operation revoke-environment', runs[cleanup])
        self.assertIn('--best-effort', runs[cleanup])

    def test_the_timer_is_installed_once_and_runs_the_reconciliation_after_a_boot(self):
        with tempfile.TemporaryDirectory() as directory:
            calls = []
            gateway_program.install_units(directory, calls.append)
            self.assertEqual(calls, [['systemctl', 'daemon-reload'], ['systemctl', 'enable', '--now', 'kit-vpn-peers.timer']])
            del calls[:]
            gateway_program.install_units(directory, calls.append)
            self.assertEqual(calls, [['systemctl', 'enable', '--now', 'kit-vpn-peers.timer']])
            self.assertIn('OnBootSec', Path(directory, 'kit-vpn-peers.timer').read_text())
            self.assertIn('kit-vpn-peers reconcile', Path(directory, 'kit-vpn-peers.service').read_text())


if __name__ == '__main__':
    unittest.main()

import json
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import public_entry_probe


class Probe(unittest.TestCase):
    def resolve(self, host, port, **kwargs):
        address = '8.8.8.8' if host.startswith(('register.', 'iam.')) else '10.0.3.10'
        return [(None, None, None, None, (address, port))]

    def run_command(self, argv, **kwargs):
        if argv[0] == 'sudo':
            return SimpleNamespace(stdout='wg0\n', returncode=0)
        if argv[0] == 'ip':
            return SimpleNamespace(stdout=json.dumps([{'dev': self.device}]), returncode=0)
        if '--header' in argv:
            return SimpleNamespace(stdout='200' if self.accept_private_host else '421', returncode=0)
        path = argv[-1]
        if any(label + '.example.test' in path for label in ('public-entry-unrecognized', 'admin', 'kibana', 'kafka', 'kafka-ui', 'rancher')):
            return SimpleNamespace(stdout='', returncode=35 if not self.accept_unknown else 0)
        status = ('302' if '/api/login/start' in path else
                  '404' if '/desk' in path or '/auth/admin' in path or '/auth/realms/master' in path or '/api/' in path else '200')
        return SimpleNamespace(stdout=status, returncode=self.curl_status)

    def setUp(self):
        self.device, self.curl_status, self.accept_unknown, self.accept_private_host = 'eth0', 0, False, False

    def blocked(self, *args, **kwargs):
        raise TimeoutError()

    def test_fixed_routes_are_checked_over_the_public_interface(self):
        self.assertEqual(public_entry_probe.verify('example.test', resolve=self.resolve, run=self.run_command, connect=self.blocked),
                         {'public_routes_passed': 12, 'unknown_sni_rejected': True, 'private_dns_names_checked': 10, 'blocked_ports_checked': 8, 'public_addresses_checked': 1})

    def test_a_non_https_open_port_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'non-HTTPS'):
            public_entry_probe.verify('example.test', resolve=self.resolve, run=self.run_command,
                                      connect=lambda *args, **kwargs: SimpleNamespace(close=lambda: None))

    def test_vpn_route_private_dns_and_http_failure_are_refused(self):
        self.device = 'wg0'
        with self.assertRaisesRegex(ValueError, 'non-WireGuard'):
            public_entry_probe.verify('example.test', resolve=self.resolve, run=self.run_command)
        self.device = 'eth0'
        with self.assertRaisesRegex(ValueError, 'public addresses'):
            public_entry_probe.verify('example.test', resolve=lambda *a, **k: [(None, None, None, None, ('10.0.0.1', 443))], run=self.run_command)
        self.curl_status = 1
        with self.assertRaisesRegex(ValueError, 'route check'):
            public_entry_probe.verify('example.test', resolve=self.resolve, run=self.run_command)
        self.curl_status = 0
        self.accept_unknown = True
        with self.assertRaisesRegex(ValueError, 'unknown TLS hostname'):
            public_entry_probe.verify('example.test', resolve=self.resolve, run=self.run_command)

    def test_dns_subsets_are_checked_and_wrong_http_status_is_refused(self):
        def divergent(host, port, **kwargs):
            ip = '8.8.8.8' if host.startswith('register.') else '1.1.1.1' if host.startswith('iam.') else '10.0.3.10'
            return [(None, None, None, None, (ip, port))]
        result = public_entry_probe.verify('example.test', resolve=divergent, run=self.run_command, connect=self.blocked)
        self.assertEqual(result['public_addresses_checked'], 2)

        def wrong_status(argv, **kwargs):
            result = self.run_command(argv, **kwargs)
            if argv[0] == 'curl' and '/desk' in argv[-1]:
                result.stdout = '200'
            return result
        with self.assertRaisesRegex(ValueError, 'route check'):
            public_entry_probe.verify('example.test', resolve=self.resolve, run=wrong_status)

    def test_public_dns_for_an_admin_site_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'publicly routable DNS'):
            public_entry_probe.verify('example.test', resolve=lambda host, port, **kw: [(None, None, None, None, ('8.8.8.8', port))],
                                      run=self.run_command, connect=self.blocked)

    def test_private_host_header_on_valid_sni_is_refused(self):
        self.accept_private_host = True
        with self.assertRaisesRegex(ValueError, 'private Host header'):
            public_entry_probe.verify('example.test', resolve=self.resolve, run=self.run_command, connect=self.blocked)

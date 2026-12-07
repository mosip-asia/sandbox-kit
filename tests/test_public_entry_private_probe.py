import json
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import public_entry_private_probe as probe


class PrivateProbe(unittest.TestCase):
    def test_support_is_read_from_the_retained_capacity_attempt(self):
        import kit_environments as ke
        from tests.test_public_entry_access import inventory
        from rdi_public_config import rdi_public
        config = rdi_public(ke.load())
        environment = ke.reference(config)['id']
        store = SimpleNamespace(client=object(), bucket='bucket', account_id='1', kms_key_arn='key', storage_protection_verifier=lambda: True)
        chain = SimpleNamespace(read=lambda: ({'stages': {'capacity': [['planned', 'authorized', 'applying', 'applied']]}}, None, None))
        with patch('chain_state_store.ChainStateStore', return_value=chain), \
                patch('chain_stage_output.read', return_value=json.dumps(inventory()).encode()) as read:
            domain, address, observ = probe.support(environment, 'chain-123', config=config, store=store)
        self.assertEqual(domain, ke.environment(environment)['domain'])
        self.assertEqual(address, '10.0.1.19')
        self.assertEqual(observ, '10.0.1.21')
        self.assertEqual(read.call_args.args[2:6], ('capacity', 'deploy', 1, 'foundation-inventory.json'))

    def test_private_check_requires_the_wireguard_route(self):
        def run(argv, **kwargs):
            return SimpleNamespace(stdout='wg0\n' if argv[0] == 'sudo' else json.dumps([{'dev': self.device}]))
        self.device = 'wg0'
        self.assertEqual(probe.verify('env.example.test', '10.0.3.10', '10.0.3.11', run=run,
                                      private_check=lambda domain, address: {'private_dns_verified': True},
                                      service_check=lambda *args: {'private_services_checked': 3}),
                         {'private_dns_verified': True, 'private_services_checked': 3})
        self.device = 'eth0'
        with self.assertRaisesRegex(ValueError, 'VPN interface'):
            probe.verify('env.example.test', '10.0.3.10', '10.0.3.11', run=run, private_check=lambda *args: {})

    def test_private_dns_or_https_failure_is_not_suppressed(self):
        def run(argv, **kwargs):
            return SimpleNamespace(stdout='wg0\n' if argv[0] == 'sudo' else json.dumps([{'dev': 'wg0'}]))
        def fail(*args):
            raise ValueError('private DNS mismatch')
        with self.assertRaisesRegex(ValueError, 'DNS mismatch'):
            probe.verify('env.example.test', '10.0.3.10', '10.0.3.11', run=run, private_check=fail)

    def test_observation_host_must_also_use_the_vpn(self):
        def run(argv, **kwargs):
            if argv[0] == 'sudo':
                return SimpleNamespace(stdout='wg0\n')
            return SimpleNamespace(stdout=json.dumps([{'dev': 'eth0' if argv[-1] == '10.0.3.11' else 'wg0'}]))
        with self.assertRaisesRegex(ValueError, 'VPN interface'):
            probe.verify('env.example.test', '10.0.3.10', '10.0.3.11', run=run,
                         private_check=lambda *args: {}, service_check=lambda *args: {})

    def test_private_services_use_reviewed_hosts_and_reject_unavailable_routes(self):
        main, observ = '10.0.3.10', '10.0.3.11'
        def resolve(host, port, **kwargs):
            ip = observ if host.startswith('rancher.') else main
            return [(None, None, None, None, (ip, port))]
        request = Mock(return_value=302)
        self.assertEqual(probe.verify_services('env.example.test', main, observ, resolve=resolve, request=request),
                         {'private_services_checked': 3})
        self.assertEqual([call.args[0] for call in request.call_args_list],
                         ['kibana.env.example.test', 'kafka.env.example.test', 'rancher.env.example.test'])
        with self.assertRaisesRegex(ValueError, 'reviewed support host'):
            probe.verify_services('env.example.test', main, observ,
                                  resolve=lambda *args, **kw: [(None, None, None, None, ('8.8.8.8', 443))], request=request)
        with self.assertRaisesRegex(ValueError, 'did not respond'):
            probe.verify_services('env.example.test', main, observ, resolve=resolve, request=lambda *args: 503)

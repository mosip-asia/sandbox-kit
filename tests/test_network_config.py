"""The config's network section is validated like the rest of the config."""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
from kit_environments import check, load, network_problems


class NetworkSection(unittest.TestCase):
    def setUp(self):
        self.config = load()
        self.region = self.config['aws']['region']

    def test_checked_in_network_is_valid_and_optional(self):
        self.assertEqual(check(self.config), [])
        without = {k: v for k, v in self.config.items() if k != 'network'}
        self.assertEqual(check(without), [])

    def test_bad_networks_are_rejected(self):
        good = self.config['network']
        cases = {
            'missing key': {k: v for k, v in good.items() if k != 'mtu'},
            'extra key': dict(good, extra=1),
            'zone of another region': dict(good, availability_zones=['eu-west-1a', 'eu-west-1b']),
            'public cidr outside the network': dict(good, public_subnet_cidrs=['192.168.1.0/24', '192.168.2.0/24']),
            'overlapping subnets': dict(good, private_subnet_cidrs=good['public_subnet_cidrs']),
            'vpn overlaps the network': dict(good, vpn_cidr='10.0.5.0/24'),
            'public address': dict(good, network_cidr='8.8.0.0/16'),
            'subnet count differs from zones': dict(good, private_subnet_cidrs=good['private_subnet_cidrs'][:1]),
            'bad port': dict(good, udp_port=70000),
            'egress points past the subnets': dict(good, egress={'enabled': True, 'public_subnet_index': 9}),
        }
        for name, network in cases.items():
            with self.subTest(name):
                self.assertTrue(network_problems(copy.deepcopy(network), self.region), name)


if __name__ == '__main__':
    unittest.main()

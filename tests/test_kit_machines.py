"""Machine groups, contract configuration and capacity come from the profile files and sandbox-kit.config.json (D4, D9)."""
import copy
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import load, reference
from kit_machines import capacity, check, foundation_inputs, check_machines, contract_configuration, environment_vms, instance_types, vcpu
from profile_selection import registry

FIXTURE = KIT / 'terraform/modules/environment-contract/test-fixtures/hackathon-small.json'

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEgC9hsoKEzGQgKN1j4APcxhfkUcwuZKH7vWFxnR/j2x test-key'


class FoundationInputs(unittest.TestCase):
    def test_vpn_cidr_comes_from_the_config_and_the_rest_is_validated(self):
        config = load()
        got = foundation_inputs(config, 'vpc-0123456789abcdef0', 'subnet-0123456789abcdef0', config['aws']['region'] + 'a', KEY + '\n')
        self.assertEqual(got['vpn_cidr'], config['access']['private_probe_ip'] + '/32')
        self.assertEqual(set(got), {'vpc_id', 'private_subnet_id', 'availability_zone', 'vpn_cidr', 'ssh_public_key'})

    def test_bad_values_are_rejected(self):
        config = load()
        good = ['vpc-0123456789abcdef0', 'subnet-0123456789abcdef0', config['aws']['region'] + 'a', KEY]
        for index, bad in [(0, 'vpc-xyz'), (1, 'sg-0123456789abcdef0'), (2, 'eu-west-1a'), (2, config['aws']['region']),
                           (3, '-----BEGIN OPENSSH PRIVATE KEY-----'), (3, KEY + '\n' + KEY)]:
            with self.subTest(bad=bad):
                values = list(good)
                values[index] = bad
                with self.assertRaises(ValueError):
                    foundation_inputs(config, *values)


class Machines(unittest.TestCase):
    def test_checked_in_files_are_valid_and_fit_the_quota(self):
        self.assertEqual(check(), [])
        for profile in registry()['profiles']:
            with self.subTest(profile=profile):
                self.assertEqual(check_machines(profile), [])

    def test_small_is_one_node_and_one_support_host_of_ten_vcpu(self):
        vms = environment_vms('hackathon', 'small')
        self.assertEqual({k: (v['count'], v['instance_type']) for k, v in vms.items()},
                         {'main-control': (1, 'r6a.2xlarge'), 'main-support': (1, 't3a.large')})
        self.assertEqual(vms['main-support']['roles'], ['nfs', 'nginx', 'postgresql'])
        self.assertNotIn('activemq', vms['main-support']['data_disks'], 'ActiveMQ is stubbed')
        self.assertEqual(vcpu(vms), 10)

    def test_reference_layout_matches_the_recorded_quota_projection(self):
        # 82 environment vCPU plus the 2 vCPU shared WireGuard host: the 84 projected in the 21 October review.
        self.assertEqual(vcpu(environment_vms('rdi-reference', 'full')), 82)
        self.assertEqual(capacity()['shared_base_vcpu'], 2)

    def test_fixture_is_the_generated_configuration(self):
        self.assertEqual(json.loads(FIXTURE.read_text()), {'configuration': contract_configuration('hackathon-small')},
                         'regenerate with kit_machines.py --environment hackathon-small --output ' + str(FIXTURE.relative_to(KIT)))

    def test_contract_configuration_reads_the_file(self):
        config = load()
        moved = copy.deepcopy(config)
        moved['environments']['event-2'] = copy.deepcopy(moved['environments']['hackathon-small'])
        moved['environments']['event-2']['size'] = 'full'
        made = contract_configuration('event-2', moved)
        self.assertEqual(made['environment_id'], 'event-2')
        self.assertEqual(made['environment_vms']['main-control']['instance_type'], 'm7a.4xlarge')
        self.assertEqual(made['shared_base_id'], config['shared_base']['id'])
        self.assertFalse(made['capabilities']['esignet']['enabled'])      # opt-in: off as checked in
        moved['environments']['event-2']['optional_groups']['esignet'] = True
        self.assertTrue(contract_configuration('event-2', moved)['capabilities']['esignet']['enabled'])
        self.assertNotIn('capabilities', contract_configuration(reference(config)['id'], config), 'the reference keeps its reviewed shape')

    def test_capacity_counts_every_declared_environment(self):
        result = capacity()
        self.assertEqual(result['total_vcpu'], 94)
        self.assertTrue(result['fits'])
        self.assertEqual(result['more_environments']['hackathon/small']['additional_that_fit'],
                         (load()['capacity']['vcpu_quota'] - result['total_vcpu']) // 10)
        crowded = copy.deepcopy(load())
        crowded['capacity']['vcpu_quota'] = 96
        crowded['environments']['training-02'] = copy.deepcopy(crowded['environments']['hackathon-small'])
        crowded['environments']['training-02'].pop('public_access', None)
        self.assertFalse(capacity(crowded)['fits'])
        self.assertTrue(any('recorded quota' in p for p in check(crowded)))
        raised = copy.deepcopy(crowded)
        raised['capacity']['vcpu_quota'] = 128
        self.assertEqual(check(raised), [])

    def test_instance_table_agrees_with_size_shapes(self):
        types = instance_types()
        from profile_sizes import load_sizes
        for name, size in load_sizes('hackathon')['sizes'].items():
            for host in ('node', 'support_host'):
                with self.subTest(size=name, host=host):
                    shape = types[size[host]['instance_type']]
                    self.assertEqual((shape['vcpu'], shape['memory_gib']), (size[host]['vcpu'], size[host]['memory_gib']))


if __name__ == '__main__':
    unittest.main()

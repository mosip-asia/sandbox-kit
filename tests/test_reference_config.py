"""Reference-environment modules take their identity, host names, domain and tags from sandbox-kit.config.json."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
import kit_environments
import reference_cluster
import reference_host
import reference_transport
from test_reference_cluster import inventory, REFERENCE

ORIGINAL = ('999900001111', 'ap-south-1', 'fixture-profile', 'fixture.invalid', 'mosip-asia', 'sandboxkit')


def fork_config():
    config = kit_environments.load()
    config['aws'].update(account_id='111122223333', region='eu-west-1', state_bucket='fork-tfstate', profile='forkprofile')
    config['compute'] = {'ami_id': 'ami-0123456789abcdef0'}
    config['network']['availability_zones'] = ['eu-west-1a', 'eu-west-1b']
    config['dns'].pop('hosted_zone_id', None)  # a fork has its own zone
    for environment in config['environments'].values():
        environment.pop('dns_records', None)
        environment.pop('public_access', None)
    config['github']['repository'] = 'other-org/other-kit'
    config['dns'] = {'dns_suffix': 'labs.example.invalid'}
    config['shared_base']['id'] = 'forkbase'
    reference = next(env for env in config['environments'].values() if env['profile'] == 'rdi-reference')
    hackathon = next(env for env in config['environments'].values() if env['profile'] == 'hackathon')
    config['environments'] = {'fork-ref': reference, 'fork-hack': hackathon}
    return config


def renamed(inv, env_id):
    return {'vm_count': inv['vm_count'],
            'hosts': {name.replace(REFERENCE + '-', env_id + '-', 1): host for name, host in inv['hosts'].items()}}


class ReferenceIdentity(unittest.TestCase):
    def test_checked_in_values_are_the_current_environment(self):
        ref = kit_environments.reference_identity()
        self.assertEqual((ref['id'], ref['account'], ref['region'], ref['profile']), ('sandboxkit', '999900001111', 'ap-south-1', 'fixture-profile'))
        self.assertEqual(ref['hosts']['rancher'], 'rancher.sandboxkit.sandbox.fixture.invalid')
        self.assertEqual(ref['hosts']['iam-observ'], 'iam-observ.sandboxkit.sandbox.fixture.invalid')
        self.assertEqual(ref['label'], 'sandboxkit-sandbox-kit')
        self.assertEqual(kit_environments.host_name('sandboxkit', 'observ', 'control'), 'sandboxkit-observ-control-1')

    def test_a_different_fork_has_no_original_value_anywhere(self):
        with patch.object(kit_environments, 'load', return_value=fork_config()):
            ref = kit_environments.reference_identity()
        text = str(ref)
        for literal in ORIGINAL:
            self.assertNotIn(literal, text)
        self.assertEqual(ref['hosts']['rancher'], 'rancher.fork-ref.labs.example.invalid')


class ReferenceModulesOnAFork(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(kit_environments, 'load', return_value=fork_config())
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_cluster_inventory_and_node_configurations_use_the_forks_host_names(self):
        inv = renamed(inventory(), 'fork-ref')
        configs = reference_cluster.node_configurations(inv)
        self.assertEqual(len(configs), 9)
        for name, config in configs.items():
            self.assertTrue(name.startswith('fork-ref-'))
            self.assertEqual((config['account'], config['region'], config['environment']), ('111122223333', 'eu-west-1', 'fork-ref'))
        self.assertNotIn('sandboxkit', str(configs))
        with self.assertRaises(ValueError):  # the original environment's host names are not this fork's inventory
            reference_cluster.verify_inventory(inventory())

    def test_the_node_label_check_requires_the_forks_own_owner_label(self):
        inv = renamed(inventory(), 'fork-ref')
        labels = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': 'fork-ref-sandbox-kit'}
        def nodes(owner):
            return {'items': [{'metadata': {'name': name, 'labels': dict(labels, **{'sandbox-kit-environment': owner})},
                               'status': {'addresses': [{'type': 'InternalIP', 'address': host['private_ip']}],
                                          'nodeInfo': {'kubeletVersion': 'v1.28.9+rke2r1'},
                                          'conditions': [{'type': 'Ready', 'status': 'True'}]}}
                              for name, host in inv['hosts'].items() if name.startswith('fork-ref-main-') and '-support-' not in name]}
        reference_cluster.assert_ready_nodes(inv, 'main', nodes('fork-ref-sandbox-kit'))
        with self.assertRaisesRegex(ValueError, 'reviewed environment owner'):
            reference_cluster.assert_ready_nodes(inv, 'main', nodes('sandboxkit-sandbox-kit'))

    def test_nginx_configuration_carries_the_forks_domain_and_hosts(self):
        inv = renamed(inventory(), 'fork-ref')
        for host in inv['hosts'].values():
            host.setdefault('data_disks', {})
        review = {'main_public_hosts': ['api.fork-ref.labs.example.invalid']}
        main = reference_transport.nginx_config(inv['hosts'], review, 'main')
        observ = reference_transport.nginx_config(inv['hosts'], review, 'observ')
        self.assertEqual((main['account'], main['region'], main['environment'], main['domain']),
                         ('111122223333', 'eu-west-1', 'fork-ref', 'fork-ref.labs.example.invalid'))
        self.assertEqual(observ['public_hosts'], ['rancher.fork-ref.labs.example.invalid', 'iam-observ.fork-ref.labs.example.invalid'])
        for config in (main, observ):
            self.assertTrue(reference_host.nginx_configuration(config).startswith('# managed-by-sandbox-kit'))
            for literal in ORIGINAL:
                self.assertNotIn(literal, str(config))


class HostSideChecks(unittest.TestCase):
    def nginx(self, **over):
        config = {'account': '111122223333', 'region': 'eu-west-1', 'instance_id': 'i-' + '1' * 17, 'private_ip': '10.0.3.10',
                  'environment': 'fork-ref', 'domain': 'fork-ref.labs.example.invalid', 'kind': 'mosip',
                  'node_ips': ['10.0.3.11'], 'control_ips': ['10.0.3.11'], 'public_hosts': ['api.fork-ref.labs.example.invalid']}
        config.update(over)
        return config

    def test_host_accepts_a_well_formed_registered_environment(self):
        self.assertIn('esignet.fork-ref.labs.example.invalid', reference_host.nginx_configuration(self.nginx()))

    def test_host_rejects_inconsistent_environment_domain_or_hosts(self):
        for over in [{'environment': 'Bad Env'}, {'domain': 'other.labs.example.invalid'}, {'domain': 'fork-ref'},
                     {'public_hosts': ['api.other.labs.example.invalid']}, {'environment': 'fork-ref', 'kind': 'x'}]:
            with self.subTest(over=over), self.assertRaises(ValueError):
                reference_host.nginx_configuration(self.nginx(**over))
        config = self.nginx()
        del config['domain']
        with self.assertRaises(ValueError):
            reference_host.nginx_configuration(config)

    def test_host_validates_account_and_region_shape_only(self):
        reference_host.validate_identity({'account': '111122223333', 'region': 'eu-west-1', 'instance_id': 'i-' + '1' * 17, 'private_ip': '10.0.3.10'})
        for account, region in [('1234', 'eu-west-1'), ('111122223333', 'nowhere')]:
            with self.assertRaises(ValueError):
                reference_host.validate_identity({'account': account, 'region': region, 'instance_id': 'i-' + '1' * 17, 'private_ip': '10.0.3.10'})


class NoForkLiterals(unittest.TestCase):
    MODULES = ('reference_transport.py', 'reference_cluster.py', 'reference_host.py')
    # Product constant: the NFS exports file name on the support host.
    PRODUCT_CONSTANTS = ('sandboxkit-observ.exports',)

    def test_no_fork_values_remain_outside_documented_product_constants(self):
        for name in self.MODULES:
            for number, line in enumerate((KIT / 'scripts/operations' / name).read_text().splitlines(), 1):
                for literal in ORIGINAL:
                    if literal in line and not any(allowed in line for allowed in self.PRODUCT_CONSTANTS):
                        self.fail('%s:%d still carries %r: %s' % (name, number, literal, line.strip()))


if __name__ == '__main__':
    unittest.main()

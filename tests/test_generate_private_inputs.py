"""The private input generator writes only config-derived, non-secret files and never overwrites."""
import json
import copy
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import generate_private_inputs as g
import kit_machines
from kit_environments import load

ACCESS = {'ami_id': 'ami-0123456789abcdef0', 'network_cidr': '10.0.0.0/16'}


class Generator(unittest.TestCase):
    def test_terraform_configuration_is_the_bare_contract_configuration(self):
        config = load()
        environment = next(iter(config['environments']))
        self.assertEqual(g.terraform_configuration(environment, config), kit_machines.contract_configuration(environment, config))

    def test_bootstrap_registers_every_environment_and_needs_numeric_ids(self):
        config = load()
        config['environments']['hackathon-small']['public_access'] = {'applications': ['register-id', 'iam']}
        got = g.bootstrap(config, '1', '2', 'vpc-0123456789abcdef0', 'subnet-0123456789abcdef0')
        self.assertEqual(got['environment_ids'], list(config['environments']))
        self.assertEqual(got['bucket_name'], config['aws']['state_bucket'])
        self.assertEqual(got['foundation_permissions']['allow_mutations'], True)
        self.assertTrue(got['enable_reference_public_entry_permissions'])
        self.assertTrue(got['enable_reference_public_entry_dns'])
        reversed_selection = copy.deepcopy(config)
        reversed_selection['environments']['hackathon-small']['public_access']['applications'].reverse()
        self.assertTrue(g.bootstrap(reversed_selection, '1', '2')['enable_reference_public_entry_dns'])
        self.assertNotIn('foundation_permissions', g.bootstrap(config, '1', '2'))
        private = copy.deepcopy(config)
        for environment in private['environments'].values():
            environment.pop('public_access', None)
        private_got = g.bootstrap(private, '1', '2')
        self.assertNotIn('enable_reference_public_entry_permissions', private_got)
        self.assertNotIn('enable_reference_public_entry_dns', private_got)
        unsupported = copy.deepcopy(config)
        unsupported['environments']['hackathon-small']['public_access']['applications'] = ['register-id']
        with self.assertRaisesRegex(ValueError, 'every public environment'):
            g.bootstrap(unsupported, '1', '2')
        both = copy.deepcopy(config)
        both['environments']['sandboxkit']['public_access'] = {'applications': ['register-id', 'iam']}
        self.assertEqual(g.bootstrap(both, '1', '2'), g.bootstrap(config, '1', '2'))     # the Terraform reads which environments from the config
        for ids in (('abc', '2'), ('1', ''), ('1', 'x2')):
            with self.assertRaises(ValueError):
                g.bootstrap(config, *ids)
        with self.assertRaises(ValueError):
            g.bootstrap(config, '1', '2', vpc_id='vpc-0123456789abcdef0')

    def test_shared_base_takes_identity_from_config_and_rejects_secret_material(self):
        config = load()
        got = g.shared_base(config, ACCESS, {'enabled': False, 'public_subnet_key': '0'})
        self.assertEqual((got['shared_base_id'], got['account_id'], got['region']),
                         (config['shared_base']['id'], config['aws']['account_id'], config['aws']['region']))
        self.assertEqual(got['access_configuration'], ACCESS)
        with self.assertRaises(ValueError):
            g.shared_base(config, {'key': '-----BEGIN OPENSSH PRIVATE KEY-----'})

    def test_shared_base_reads_the_network_section_of_the_config(self):
        config = load()
        got = g.shared_base(config)
        access, egress = g.network_inputs(config)
        self.assertEqual(got['access_configuration'], access)
        self.assertEqual(got['egress_configuration'], egress)
        self.assertEqual(access['ami_id'], config['compute']['ami_id'])
        self.assertNotIn('egress', access)
        without = {k: v for k, v in config.items() if k != 'network'}
        with self.assertRaises(ValueError):
            g.shared_base(without)

    def test_write_is_private_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'out.json'
            digest = g.write(path, {'a': 1})
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(json.loads(path.read_text()), {'a': 1})
            self.assertEqual(len(digest), 64)
            with self.assertRaises(FileExistsError):
                g.write(path, {'a': 2})

if __name__ == '__main__':
    unittest.main()

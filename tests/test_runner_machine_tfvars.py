"""Runner machine inputs are bound to the registered configuration and handoff."""
import copy
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from runner_machine_tfvars import generate, write_new
import kit_environments as ke
import kit_machines

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEgC9hsoKEzGQgKN1j4APcxhfkUcwuZKH7vWFxnR/j2x test-key'


class RunnerMachineInputsTests(unittest.TestCase):
    def setUp(self):
        self.config = ke.load()
        self.env = next(iter(self.config['environments']))
        self.zone = self.config['network']['availability_zones'][0]
        base = self.config['shared_base']['id']
        self.outputs = {'contract': {'sensitive': False, 'value': {
            'shared_base_id': base, 'state_key': 'shared/%s/base/terraform.tfstate' % base,
            'resource_handoff': {'shared_base_id': base, 'vpc_id': 'vpc-0123456789abcdef0',
                                 'private_subnet_ids': {'0': 'subnet-0123456789abcdef0'}}}}}

    def make(self, outputs=None, subnet_key='0', zone=None, key=KEY):
        return generate(self.env, self.config, self.outputs if outputs is None else outputs,
                        subnet_key, self.zone if zone is None else zone, key)

    def test_correct_inputs_use_registered_machine_contract(self):
        result = self.make()
        self.assertEqual(result['configuration'], kit_machines.contract_configuration(self.env, self.config))
        self.assertEqual(result['foundation']['private_subnet_id'], 'subnet-0123456789abcdef0')
        self.assertEqual(result['foundation']['availability_zone'], self.zone)
        self.assertEqual(result['foundation']['ssh_public_key'], KEY)
        self.assertNotIn('public_entry', result, 'ordinary capacity defers public entry to its dedicated review')

    def test_rejects_missing_or_mismatched_handoff(self):
        cases = [{}, {'contract': {'sensitive': True, 'value': self.outputs['contract']['value']}}]
        for path, value in [('shared_base_id', 'other'), ('state_key', 'other')]:
            bad = copy.deepcopy(self.outputs)
            bad['contract']['value'][path] = value
            cases.append(bad)
        for path, value in [('shared_base_id', 'other'), ('vpc_id', 'bad'), ('private_subnet_ids', {})]:
            bad = copy.deepcopy(self.outputs)
            bad['contract']['value']['resource_handoff'][path] = value
            cases.append(bad)
        for bad in cases:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.make(outputs=bad)

    def test_rejects_unverified_zone_index_and_malformed_keys(self):
        for index, zone, key in [('00', self.zone, KEY), ('1', self.zone, KEY),
                                  ('0', 'wrong-zone', KEY), ('0', self.zone, 'ssh-ed25519 AAAA'),
                                  ('0', self.zone, KEY + '\n' + KEY),
                                  ('0', self.zone, '-----BEGIN OPENSSH PRIVATE KEY-----')]:
            with self.subTest(index=index, zone=zone, key=key), self.assertRaises(ValueError):
                self.make(subnet_key=index, zone=zone, key=key)

    def test_writes_private_file_once_without_printing(self):
        document = self.make()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'machines.tfvars.json'
            write_new(path, document)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(json.loads(path.read_text()), document)
            with self.assertRaises(FileExistsError):
                write_new(path, {})
            self.assertEqual(json.loads(path.read_text()), document)


if __name__ == '__main__':
    unittest.main()

"""A fork that declares only selection (hackathon) environments imports every module and fails closed on reference code."""
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
import foundation_runner
import kit_environments

IMPORT_ALL = r'''
import importlib, json, sys
from pathlib import Path
kit = Path(sys.argv[1]); config = json.loads(sys.argv[2])
sys.path[:0] = [str(kit / 'scripts/implementation'), str(kit / 'scripts/operations')]
import kit_environments
if config:
    kit_environments.load = lambda path=None: config
failures = {}
for folder in ('scripts/implementation', 'scripts/operations'):
    for path in sorted((kit / folder).glob('*.py')):
        try:
            importlib.import_module(path.stem)
        except BaseException as error:  # a module that cannot import for any reason is reported
            failures[path.stem] = type(error).__name__ + ': ' + str(error)[:120]
print(json.dumps(failures))
'''


def import_failures(config):
    out = subprocess.run([sys.executable, '-I', '-c', IMPORT_ALL, str(KIT), json.dumps(config)],
                         capture_output=True, text=True, timeout=300, cwd=str(KIT))
    return json.loads(out.stdout.strip().splitlines()[-1])


def selection_only():
    config = kit_environments.load()
    config['environments'] = {name: env for name, env in config['environments'].items() if env['profile'] != 'rdi-reference'}
    return config


class SelectionOnlyFork(unittest.TestCase):
    def test_the_config_is_valid_without_a_reference_environment(self):
        self.assertEqual(kit_environments.check(selection_only()), [])

    def test_every_module_imports_when_no_reference_environment_is_declared(self):
        baseline = import_failures(None)
        broken = import_failures(selection_only())
        self.assertEqual({name: reason for name, reason in broken.items() if name not in baseline}, {})

    def test_the_reference_identity_is_inert_and_fails_closed(self):
        config = selection_only()
        ref = kit_environments.reference_identity(config)
        self.assertIs(ref['declared'], False)
        self.assertEqual(ref['id'], kit_environments.INERT_REFERENCE_ID)
        self.assertNotIn(ref['id'], config['environments'])
        with self.assertRaisesRegex(ValueError, 'not declared'):
            kit_environments.operation_scope(ref['id'], config)  # no guard or scope can be built for it
        with self.assertRaises(ValueError):
            kit_environments.reference(config)

    def test_the_shared_gateway_check_needs_no_reference_environment(self):
        config = selection_only()
        def gateway(base):
            return {'State': {'Name': 'running'}, 'VpcId': 'vpc-1', 'PrivateIpAddress': '10.0.1.5',
                    'Tags': [{'Key': 'KitSharedBase', 'Value': base}, {'Key': 'KitRole', 'Value': 'wireguard'}]}
        inputs = {'foundation': {'vpc_id': 'vpc-1', 'vpn_cidr': '10.0.1.5/32'}}
        with patch.object(foundation_runner, 'load_config', return_value=config):
            foundation_runner.verify_private_source(inputs, [gateway(config['shared_base']['id'])])
            with self.assertRaisesRegex(ValueError, 'Shared access host identity'):
                foundation_runner.verify_private_source(inputs, [gateway('another-base')])

    def test_the_inert_id_cannot_be_registered(self):
        config = kit_environments.load()
        config['environments'][kit_environments.INERT_REFERENCE_ID] = config['environments']['hackathon-small']
        self.assertTrue(any('reserved environment id' in p for p in kit_environments.check(config)))

    def test_a_declared_reference_is_reported_as_declared(self):
        self.assertIs(kit_environments.reference_identity()['declared'], True)


if __name__ == '__main__':
    unittest.main()

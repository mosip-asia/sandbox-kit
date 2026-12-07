"""Workflows take their AWS scope from sandbox-kit.config.json through export_kit_scope.py, never from variables."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
import export_kit_scope as export
import kit_environments as ke

OK_ACTIONS = {'repository': 'mosip-asia/sandbox-kit', 'ref': 'refs/heads/main'}


def fork():
    config = ke.load()
    config['aws'].update(account_id='111122223333', region='eu-west-1', state_bucket='fork-tfstate', profile='forkprofile')
    config['compute'] = {'ami_id': 'ami-0123456789abcdef0'}
    config['network']['availability_zones'] = ['eu-west-1a', 'eu-west-1b']
    config['dns'].pop('hosted_zone_id', None)  # a fork has its own zone
    for environment in config['environments'].values():
        environment.pop('dns_records', None)
        environment.pop('public_access', None)
    config['github'].update(repository='other-org/other-kit', branch='release')
    config['dns'] = {'dns_suffix': 'labs.example.invalid'}
    config['access']['private_probe_ip'] = '10.0.1.5'
    config['environments'] = {'fork-ref': config['environments']['sandboxkit'], 'fork-hack': config['environments']['hackathon-small']}
    return config


class Exported(unittest.TestCase):
    def test_checked_in_environment_matches_the_values_the_workflows_used_to_read_from_variables(self):
        values = export.scope_variables('sandboxkit', actions=OK_ACTIONS)
        self.assertEqual(values['KIT_ACCOUNT'], '999900001111')
        self.assertEqual(values['KIT_REGION'], 'ap-south-1')
        self.assertEqual(values['KIT_BUCKET'], 'mosip-sandbox-kit-tfstate-999900001111-ap-south-1')
        self.assertEqual(values['KIT_ROLE'], 'arn:aws:iam::999900001111:role/sandboxkit-actions-env-sandboxkit')
        self.assertEqual((values['KIT_PROFILE'], values['KIT_STATE_PREFIX']), ('fixture-profile', 'environments/sandboxkit'))
        self.assertEqual(values['KIT_PRIVATE_PROBE_IP'], '10.0.1.4')  # the value of the old KIT_PRIVATE_PROBE_IP variable

    def test_the_role_for_another_environment_is_derived_the_same_way(self):
        self.assertEqual(export.scope_variables('hackathon-small')['KIT_ROLE'],
                         'arn:aws:iam::999900001111:role/sandboxkit-actions-env-hackathon-small')

    def test_unprefixed_names_for_the_stage_workflow(self):
        values = export.scope_variables('sandboxkit', prefix='')
        self.assertEqual({k for k in values if k in ('ACCOUNT', 'REGION', 'BUCKET', 'ROLE')}, {'ACCOUNT', 'REGION', 'BUCKET', 'ROLE'})

    def test_a_different_fork_exports_only_its_own_values(self):
        values = export.scope_variables('fork-hack', config=fork(), require_probe=True,
                                        actions={'repository': 'other-org/other-kit', 'ref': 'refs/heads/release'})
        self.assertEqual(values['KIT_ROLE'], 'arn:aws:iam::111122223333:role/sandboxkit-actions-env-fork-hack')
        self.assertEqual((values['KIT_BUCKET'], values['KIT_PROFILE'], values['KIT_PRIVATE_PROBE_IP']), ('fork-tfstate', 'forkprofile', '10.0.1.5'))
        text = str(values)
        for literal in ('999900001111', 'ap-south-1', 'fixture-profile', 'mosip-asia'):
            self.assertNotIn(literal, text)


class Refused(unittest.TestCase):
    def test_unregistered_environment(self):
        with self.assertRaisesRegex(ValueError, 'not declared'):
            export.scope_variables('nowhere')

    def test_other_repository_or_untrusted_ref_in_actions(self):
        for actions in ({'repository': 'x/y', 'ref': 'refs/heads/main'}, {'repository': 'mosip-asia/sandbox-kit', 'ref': 'refs/heads/feature'},
                        {'repository': 'mosip-asia/sandbox-kit', 'ref': 'refs/pull/1/merge'}, {'repository': None, 'ref': None}):
            with self.subTest(actions=actions), self.assertRaises(ValueError):
                export.scope_variables('sandboxkit', actions=actions)

    def test_the_forks_branch_is_the_only_trusted_ref(self):
        config = fork()
        with self.assertRaises(ValueError):
            export.scope_variables('fork-ref', config=config, actions={'repository': 'other-org/other-kit', 'ref': 'refs/heads/main'})

    def test_reference_only_and_probe_requirements(self):
        with self.assertRaisesRegex(ValueError, 'reference environment only'):
            export.scope_variables('hackathon-small', reference_only=True)
        without = ke.load()
        without['access'].pop('private_probe_ip', None)
        with self.assertRaisesRegex(ValueError, 'private_probe_ip'):
            export.scope_variables('sandboxkit', config=without, require_probe=True)

    def test_an_invalid_config_is_never_exported(self):
        config = ke.load()
        config['aws']['account_id'] = 'not-an-account'
        with self.assertRaises(ValueError):
            export.scope_variables('sandboxkit', config=config)

    def test_values_that_could_inject_into_the_environment_file_are_refused(self):
        config = ke.load()
        config['aws']['profile'] = 'a\nEVIL=1'
        with self.assertRaises(ValueError):
            export.scope_variables('sandboxkit', config=config)

    def test_probe_must_be_a_private_ipv4_address(self):
        for probe in ('8.8.8.8', 'not-an-ip', '::1', '10.0.0.0/8'):
            config = ke.load()
            config['access']['private_probe_ip'] = probe
            with self.subTest(probe=probe):
                self.assertTrue(any('private_probe_ip' in p for p in ke.check(config)))
        config = ke.load()
        config['access']['private_probe_ip'] = '10.0.1.5'
        self.assertEqual(ke.check(config), [])


class Cli(unittest.TestCase):
    def test_writes_validated_lines_to_the_environment_file(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / 'github_env'
            with patch.dict('os.environ', {'GITHUB_ACTIONS': 'true', 'GITHUB_REPOSITORY': OK_ACTIONS['repository'], 'GITHUB_REF': OK_ACTIONS['ref']}):
                export.main(['--environment', 'sandboxkit', '--env-file', str(target)])
            lines = target.read_text().splitlines()
            self.assertIn('KIT_ACCOUNT=999900001111', lines)
            self.assertIn('KIT_ROLE=arn:aws:iam::999900001111:role/sandboxkit-actions-env-sandboxkit', lines)
            self.assertTrue(all('=' in line for line in lines))

    def test_nothing_is_written_when_the_run_is_not_allowed(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / 'github_env'
            with patch.dict('os.environ', {'GITHUB_ACTIONS': 'true', 'GITHUB_REPOSITORY': 'x/y', 'GITHUB_REF': 'refs/heads/main'}):
                with self.assertRaises(SystemExit):
                    export.main(['--environment', 'sandboxkit', '--env-file', str(target)])
            self.assertFalse(target.exists())


if __name__ == '__main__':
    unittest.main()

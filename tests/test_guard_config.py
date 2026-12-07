"""Guards and sessions take identity, profile and names from sandbox-kit.config.json, not literals."""
import copy
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
import destroy_guard
import kit_environments
import with_guard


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
    config['shared_base']['id'] = 'forkbase'
    reference = next(env for env in config['environments'].values() if env['profile'] == 'rdi-reference')
    hackathon = next(env for env in config['environments'].values() if env['profile'] == 'hackathon')
    config['environments'] = {'fork-ref': reference, 'fork-hack': hackathon}
    return config


class WithGuard(unittest.TestCase):
    def run_guard(self, argv, config):
        calls = []
        conflict = types.SimpleNamespace(returncode=1, stdout='', stderr='PreconditionFailed')

        def fake_run(command, **kwargs):
            calls.append(command)
            return conflict
        with patch.object(sys, 'argv', ['with_guard.py'] + argv), patch.object(kit_environments, 'load', return_value=config), \
             patch.object(with_guard, 'load', return_value=config), \
             patch.object(with_guard, 'session', return_value=({}, ['aws'])) as session, \
             patch.object(with_guard.subprocess, 'run', side_effect=fake_run):
            try:
                code = with_guard.main()
            except SystemExit as error:
                code = ('exit', error.code)
        return code, calls, session

    def args(self, scope, identity, **over):
        values = dict(account='111122223333', region='eu-west-1', bucket='fork-tfstate')
        values.update(over)
        return ['--profile', 'forkprofile', '--account', values['account'], '--region', values['region'], '--bucket', values['bucket'],
                '--scope', scope, '--identity', identity, '--', 'noop']

    def test_environment_lock_key_follows_the_forks_environment_id(self):
        code, calls, _ = self.run_guard(self.args('environment', 'fork-hack'), fork_config())
        self.assertEqual(code, 75)
        put = calls[0]
        self.assertEqual(put[put.index('--key') + 1], 'guards/environments/fork-hack.lock')
        self.assertEqual(put[put.index('--expected-bucket-owner') + 1], '111122223333')

    def test_shared_lock_key_follows_the_forks_shared_base(self):
        code, calls, _ = self.run_guard(self.args('shared', 'forkbase'), fork_config())
        self.assertEqual(code, 75)
        self.assertEqual(calls[0][calls[0].index('--key') + 1], 'guards/shared/forkbase.lock')

    def test_the_original_accounts_values_are_refused_on_a_fork(self):
        for scope, identity, over in [
                ('environment', 'sandboxkit', {}), ('environment', 'fork-hack', {'account': '999900001111'}),
                ('environment', 'fork-hack', {'bucket': 'other-bucket'}), ('environment', 'fork-hack', {'region': 'ap-south-1'}),
                ('shared', 'sandboxkit', {}), ('shared', 'forkbase', {'bucket': 'other-bucket'}),
                ('shared', 'forkbase', {'account': '999900001111'})]:
            with self.subTest(scope=scope, identity=identity, over=over):
                code, calls, session = self.run_guard(self.args(scope, identity, **over), fork_config())
                self.assertEqual(code[0], 'exit')
                self.assertEqual(calls, [])
                session.assert_not_called()


class DestroyGuard(unittest.TestCase):
    def test_survivor_audit_uses_the_configured_profile_region_and_tags(self):
        config = fork_config()
        seen = []

        def invoke(phase, argv, timeout=None):
            seen.append(argv)
            return json.dumps({'Reservations': [], 'Volumes': [], 'NatGateways': []}).encode()
        commands = types.SimpleNamespace(environment='fork-hack', invoke=invoke, work=Path('.'))
        with patch.object(kit_environments, 'load', return_value=config), patch.object(destroy_guard, 'next_read_phase', lambda c, p: p):
            result = destroy_guard.survivor_audit(commands, {})
        self.assertTrue(result['complete'])
        for argv in seen:
            self.assertEqual(argv[:6], ['aws', '--profile', 'forkprofile', '--region', 'eu-west-1', '--no-cli-pager'])
        filters = [a for argv in seen for a in argv if a.startswith('Name=tag:')]
        self.assertIn('Name=tag:KitEnvironment,Values=fork-hack', filters)
        self.assertIn('Name=tag:sandbox-kit-environment,Values=fork-hack-sandbox-kit', filters)
        self.assertNotIn('sandboxkit', json.dumps(seen))
        self.assertNotIn('ap-south-1', json.dumps(seen))

    def test_an_unregistered_environment_is_refused_not_defaulted(self):
        commands = types.SimpleNamespace(environment='nowhere', invoke=None, work=Path('.'))
        with self.assertRaisesRegex(ValueError, 'not declared'):
            destroy_guard.survivor_audit(commands, {})
        with self.assertRaises(AttributeError):  # no silent sandboxkit fallback when the environment is missing
            destroy_guard.release_orphaned_rancher_finalizers(types.SimpleNamespace(), {}, {})


class Profile(unittest.TestCase):
    def test_profile_defaults_validates_and_can_be_overridden(self):
        config = kit_environments.load()
        self.assertEqual(kit_environments.aws_profile(config), 'fixture-profile')
        minimal = {k: v for k, v in config.items()}
        minimal['aws'] = {'account_id': '111122223333', 'region': 'eu-west-1'}
        filled = kit_environments.with_defaults(minimal)
        self.assertEqual(kit_environments.aws_profile(filled), kit_environments.DEFAULT_AWS_PROFILE)
        self.assertEqual(filled['aws']['state_bucket'], 'mosip-sandbox-kit-tfstate-111122223333-eu-west-1')
        bad = copy.deepcopy(filled)
        bad['aws']['profile'] = 'has space'
        self.assertTrue(any('aws needs' in p for p in kit_environments.check(bad)))


if __name__ == '__main__':
    unittest.main()

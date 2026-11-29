"""Plan wrapper tests use stubbed subprocesses; no AWS requests or Terraform applies."""
from argparse import Namespace
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import plan_chain_store as planner


class PlanWrapperTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        config = planner.ke.load()
        self.args = Namespace(config=str(KIT / 'sandbox-kit.config.json'), environment=next(iter(config['environments'])),
                              account=config['aws']['account_id'], region=config['aws']['region'],
                              profile=config['aws']['profile'], caller_arn='arn:aws:iam::' + config['aws']['account_id'] + ':user/test', state=self.temp.name + '/state',
                              plan=self.temp.name + '/plan', new_state=True, phase='key', bucket=None,
                              kms_key_arn=None, bucket_policy=None, role_policy=None)
        self.calls = []

    def fake_run(self, command, **kwargs):
        self.calls.append(command)
        if command[0] == 'git':
            output = b'a' * 40 + b'\n' if 'rev-parse' in command else b''
        elif command[0] == 'aws':
            output = json.dumps({'Account': self.args.account, 'Arn': self.args.caller_arn}).encode()
        elif 'show' in command:
            output = b'{"resource_changes": []}'
        else:
            output = b''
        return subprocess.CompletedProcess(command, 0, stdout=output)

    def test_key_plan_calls_validator_and_no_apply(self):
        with mock.patch.object(planner.review, 'validate_key_plan', return_value=True) as validate:
            binding = planner.execute(self.args, self.fake_run)
        validate.assert_called_once()
        self.assertEqual(binding['phase'], 'key')
        self.assertEqual(binding['account'], self.args.account)
        self.assertEqual(binding['kit_revision'], 'a' * 40)
        self.assertEqual(binding['environment'], self.args.environment)
        self.assertEqual(binding['region'], self.args.region)
        self.assertEqual(binding['profile'], self.args.profile)
        self.assertEqual(binding['config_path'], str(Path(self.args.config).resolve()))
        self.assertEqual(binding['plan_path'], str(Path(self.args.plan).absolute()))
        self.assertIn('scripts/operations/apply_chain_key.py', binding['source_sha256'])
        for name in ('plan_sha256', 'config_sha256', 'provider_lock_sha256'):
            self.assertRegex(binding[name], r'^[0-9a-f]{64}$')
        self.assertIn('terraform/chain-protected-key/main.tf', binding['source_sha256'])
        self.assertTrue(Path(self.args.plan).exists())
        self.assertEqual(Path(self.args.plan).stat().st_mode & 0o777, 0o600)
        self.assertFalse(any('apply' in call for call in self.calls))
        self.assertFalse(any('-lock=false' in call for call in self.calls))

    @unittest.skipUnless(shutil.which('terraform'), 'Terraform is unavailable')
    def test_local_backend_initialization_can_plan(self):
        directory = Path(self.temp.name) / 'root'
        directory.mkdir()
        (directory / 'main.tf').write_text('terraform {\n  backend "local" {}\n}\noutput "ready" { value = true }\n')
        state = Path(self.temp.name) / 'actual.tfstate'
        plan = Path(self.temp.name) / 'saved.plan'
        env = dict(os.environ, TF_DATA_DIR=str(Path(self.temp.name) / 'data'), TF_IN_AUTOMATION='1')
        prefix = ['terraform', '-chdir=' + str(directory)]
        subprocess.run(prefix + ['init', '-backend-config=path=' + str(state), '-input=false', '-lockfile=readonly'],
                       env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=30)
        subprocess.run(prefix + ['plan', '-input=false', '-state=' + str(state), '-out=' + str(plan)],
                       env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=30)
        self.assertTrue(plan.is_file())
        self.assertFalse(state.exists())

    def test_bad_scope_and_state_fail_before_cloud(self):
        self.args.account = '000000000000'
        with self.assertRaises(ValueError):
            planner.execute(self.args, self.fake_run)
        self.assertFalse(self.calls)
        self.args.account = planner.ke.load()['aws']['account_id']
        self.args.new_state = False
        with self.assertRaises(ValueError):
            planner.execute(self.args, self.fake_run)
        self.assertFalse(self.calls)

    def test_source_injection_fails_before_aws(self):
        original = Path.iterdir
        def altered(path):
            entries = list(original(path))
            if path == KIT / 'terraform/chain-protected-key':
                entries.append(path / 'unexpected.tf.json')
            return iter(entries)
        with mock.patch.object(Path, 'iterdir', altered), self.assertRaises(ValueError):
            planner.execute(self.args, self.fake_run)
        self.assertFalse(self.calls)

    def test_caller_mismatch_fails_before_terraform(self):
        def wrong(command, **kwargs):
            if command[0] == 'git':
                return self.fake_run(command, **kwargs)
            self.calls.append(command)
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps({'Account': self.args.account, 'Arn': 'wrong'}).encode())
        with self.assertRaises(ValueError):
            planner.execute(self.args, wrong)
        self.assertEqual(sum(call[0] == 'aws' for call in self.calls), 1)
        self.assertFalse(any(call[0] == 'terraform' for call in self.calls))

    def test_dirty_checkout_refused_before_aws(self):
        def dirty(command, **kwargs):
            if command[0] == 'git' and 'status' in command:
                return subprocess.CompletedProcess(command, 0, stdout=b'?? untracked-source\n')
            return self.fake_run(command, **kwargs)
        with self.assertRaises(ValueError):
            planner.execute(self.args, dirty)
        self.assertFalse(any(call[0] == 'aws' for call in self.calls))

    def test_revision_change_removes_saved_plan(self):
        count = [0]
        def changed(command, **kwargs):
            if command[0] == 'git' and 'rev-parse' in command:
                count[0] += 1
                if count[0] >= 3:
                    return subprocess.CompletedProcess(command, 0, stdout=b'b' * 40 + b'\n')
            return self.fake_run(command, **kwargs)
        with self.assertRaises(ValueError):
            planner.execute(self.args, changed)
        self.assertFalse(Path(self.args.plan).exists())
        self.assertFalse(any('plan' in call for call in self.calls if call[0] == 'terraform'))

    def test_existing_state_binding(self):
        self.args.new_state = False
        Path(self.args.state).write_text(json.dumps({'lineage': 'unique-lineage', 'serial': 42}))
        with mock.patch.object(planner.review, 'validate_key_plan', return_value=True):
            binding = planner.execute(self.args, self.fake_run)
        self.assertEqual(binding['state']['lineage'], 'unique-lineage')
        self.assertEqual(binding['state']['serial'], 42)
        self.assertRegex(binding['state']['sha256'], r'^[0-9a-f]{64}$')
        self.assertEqual(binding['state']['path'], str(Path(self.args.state).resolve()))
        self.assertEqual(binding['caller_arn'], self.args.caller_arn)

    def test_invalid_plan_is_removed(self):
        with self.assertRaises(ValueError):
            planner.execute(self.args, self.fake_run)
        self.assertFalse(Path(self.args.plan).exists())

    def test_store_plan_uses_explicit_reviewed_documents(self):
        self.args.phase = 'store'
        self.args.bucket = 'protected-test-bucket'
        self.args.kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/example'
        self.args.bucket_policy = self.temp.name + '/bucket.json'
        self.args.role_policy = self.temp.name + '/role.json'
        Path(self.args.bucket_policy).write_text('{"reviewed": "bucket"}')
        Path(self.args.role_policy).write_text('{"reviewed": "role"}')
        with mock.patch.object(planner.review, 'validate', return_value=True) as validate:
            binding = planner.execute(self.args, self.fake_run)
        self.assertEqual(validate.call_args.kwargs['reviewed_bucket_policy'], {'reviewed': 'bucket'})
        self.assertEqual(validate.call_args.kwargs['reviewed_role_policy'], {'reviewed': 'role'})
        self.assertEqual(validate.call_args.kwargs['module_address'], 'module.store')
        self.assertEqual(binding['bucket'], self.args.bucket)
        self.assertEqual(binding['kms_key_arn'], self.args.kms_key_arn)
        self.assertRegex(binding['reviewed_bucket_policy_sha256'], r'^[0-9a-f]{64}$')
        self.assertRegex(binding['reviewed_role_policy_sha256'], r'^[0-9a-f]{64}$')
        self.assertIn('scripts/operations/apply_chain_store.py', binding['source_sha256'])

    def test_store_requires_explicit_reviewed_policies(self):
        self.args.phase = 'store'
        with self.assertRaises(ValueError):
            planner.execute(self.args, self.fake_run)
        self.assertFalse(self.calls)


if __name__ == '__main__':
    unittest.main()

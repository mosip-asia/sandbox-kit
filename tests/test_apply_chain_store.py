"""Store apply is limited to a reviewed saved plan and read-only postchecks."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import apply_chain_store as helper
import kit_environments as ke
import review_chain_store_plan as review


class ApplyStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        helper.ROOT = self.root
        for relative in ('terraform/chain-protected-store/main.tf',
                         'terraform/modules/chain-protected-store/main.tf',
                         'terraform/modules/kit-environments/main.tf',
                         'terraform/chain-protected-store/.terraform.lock.hcl',
                         'scripts/operations/plan_chain_store.py',
                         'scripts/operations/apply_chain_store.py',
                         'scripts/operations/review_chain_store_plan.py',
                         'scripts/implementation/kit_environments.py', 'plan.bin'):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('fixture:' + relative)
        self.config_path = self.root / 'sandbox-kit.config.json'
        shutil.copyfile(KIT / 'sandbox-kit.config.json', self.config_path)
        config = ke.load(self.config_path)
        self.environment = next(iter(config['environments']))
        self.account, self.region, self.profile = (config['aws']['account_id'], config['aws']['region'], config['aws']['profile'])
        self.bucket = 'protected-store-fixture-20261116'
        self.kms = 'arn:aws:kms:' + self.region + ':' + self.account + ':key/fixture-key'
        self.role = ke.identifiers(self.environment, config)['role_name']
        self.bucket_policy, self.role_policy = review.expected_policies(
            self.bucket, self.role, self.account, self.environment,
            config['aws']['state_bucket'], config['shared_base']['id'], self.kms)
        self.caller = 'arn:aws:iam::' + self.account + ':user/fixture'
        self.plan = self.root / 'plan.bin'
        self.state = self.root / 'state.tfstate'
        self.sources = ('terraform/chain-protected-store/main.tf',
                        'terraform/modules/chain-protected-store/main.tf',
                        'scripts/operations/plan_chain_store.py',
                        'scripts/operations/apply_chain_store.py',
                        'scripts/operations/review_chain_store_plan.py',
                        'scripts/implementation/kit_environments.py',
                        'terraform/modules/kit-environments/main.tf')
        self.receipt = {'phase': 'store', 'account': self.account, 'caller_arn': self.caller,
            'state': {'path': str(self.state), 'sha256': None, 'lineage': None, 'serial': None},
            'plan_sha256': helper.digest(self.plan),
            'config_sha256': helper.digest(self.config_path),
            'provider_lock_sha256': helper.digest(self.root / 'terraform/chain-protected-store/.terraform.lock.hcl'),
            'source_sha256': {relative: helper.digest(self.root / relative) for relative in self.sources},
            'kit_revision': 'a' * 40, 'environment': self.environment, 'region': self.region,
            'profile': self.profile, 'config_path': str(self.config_path), 'plan_path': str(self.plan),
            'bucket': self.bucket, 'kms_key_arn': self.kms,
            'reviewed_bucket_policy_sha256': helper.document_digest(self.bucket_policy),
            'reviewed_role_policy_sha256': helper.document_digest(self.role_policy)}
        self.receipt_path = self.root / 'receipt.json'
        self.save_receipt()
        self.owner_id = 'canonical-owner-id'
        self.policy_name = 'managed-store-runner-policy'
        self.bad_post = None
        self.dirty = False
        self.bad_caller = False
        self.bad_revision = False
        self.calls = []

    def save_receipt(self):
        self.receipt_path.write_text(json.dumps(self.receipt))

    def run_command(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[0] == 'git' and 'rev-parse' in argv:
            output = ('b' if self.bad_revision else 'a') * 40
        elif argv[0] == 'git' and 'status' in argv:
            output = ' M fixture' if self.dirty else ''
        elif argv[0] == 'terraform' and 'apply' in argv:
            output = ''
        elif argv[0] == 'terraform' and 'init' in argv:
            output = ''
        elif argv[0] == 'terraform' and 'show' in argv and argv[-1] == str(self.plan):
            output = '{}'
        elif argv[0] == 'terraform' and 'show' in argv:
            output = json.dumps({'values': {'root_module': {'child_modules': [{
                'address': 'module.store', 'resources': [
                    {'address': 'module.store.aws_s3_bucket.store', 'values': {'bucket': self.bucket}},
                    {'address': 'module.store.aws_s3_bucket_server_side_encryption_configuration.store',
                     'values': {'rule': [{'apply_server_side_encryption_by_default': [{'kms_master_key_id': self.kms}]}]}},
                    {'address': 'module.store.aws_iam_role_policy.runner',
                     'values': {'name': self.policy_name, 'role': self.role}}]}]}}})
        elif argv[0] == 'aws' and 'get-caller-identity' in argv:
            output = json.dumps({'Account': self.account, 'Arn': 'arn:wrong' if self.bad_caller else self.caller})
        elif argv[0] == 'aws' and 'list-buckets' in argv:
            output = json.dumps({'Owner': {'ID': self.owner_id}, 'Buckets': [{'Name': self.bucket}]})
        elif argv[0] == 'aws' and 'get-bucket-acl' in argv:
            output = json.dumps({'Owner': {'ID': self.owner_id}})
        elif argv[0] == 'aws' and 'get-bucket-location' in argv:
            output = json.dumps({'LocationConstraint': self.region})
        elif argv[0] == 'aws' and 'get-bucket-versioning' in argv:
            output = json.dumps({'Status': 'Suspended' if self.bad_post == 'versioning' else 'Enabled'})
        elif argv[0] == 'aws' and 'get-bucket-encryption' in argv:
            output = json.dumps({'ServerSideEncryptionConfiguration': {'Rules': [{
                'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'aws:kms', 'KMSMasterKeyID': self.kms}}]}})
        elif argv[0] == 'aws' and 'get-public-access-block' in argv:
            values = {key: True for key in ('BlockPublicAcls', 'BlockPublicPolicy', 'IgnorePublicAcls', 'RestrictPublicBuckets')}
            if self.bad_post == 'public-access': values['BlockPublicPolicy'] = False
            output = json.dumps({'PublicAccessBlockConfiguration': values})
        elif argv[0] == 'aws' and 'get-bucket-policy' in argv:
            policy = self.bucket_policy
            if self.bad_post == 'bucket-policy': policy = {'Version': '2012-10-17', 'Statement': []}
            output = json.dumps({'Policy': json.dumps(policy)})
        elif argv[0] == 'aws' and 'list-role-policies' in argv:
            output = json.dumps({'PolicyNames': [self.policy_name]})
        elif argv[0] == 'aws' and 'get-role-policy' in argv:
            policy = self.role_policy
            if self.bad_post == 'role-policy': policy = {'Version': '2012-10-17', 'Statement': []}
            output = json.dumps({'PolicyDocument': policy})
        else:
            self.fail('Unexpected stubbed command: ' + ' '.join(argv))
        return subprocess.CompletedProcess(argv, 0, stdout=output.encode())

    def execute(self):
        with mock.patch.object(helper.review, 'validate', return_value=True) as validate:
            result = helper.execute(self.receipt_path, run=self.run_command)
        validate.assert_called_once()
        return result, validate

    def test_applies_only_saved_plan_and_verifies_all_controls(self):
        result, validate = self.execute()
        self.assertEqual(result['bucket'], self.bucket)
        self.assertTrue(result['verified'])
        self.assertEqual(validate.call_args.kwargs['reviewed_bucket_policy'], self.bucket_policy)
        self.assertEqual(validate.call_args.kwargs['reviewed_role_policy'], self.role_policy)
        apply_calls = [argv for argv in self.calls if argv[0] == 'terraform' and 'apply' in argv]
        self.assertEqual(len(apply_calls), 1)
        self.assertEqual(apply_calls[0][-1], str(self.plan))
        self.assertTrue(any('get-bucket-acl' in argv for argv in self.calls))
        self.assertTrue(any('get-bucket-versioning' in argv for argv in self.calls))
        self.assertTrue(any('get-bucket-encryption' in argv for argv in self.calls))
        self.assertTrue(any('get-public-access-block' in argv for argv in self.calls))
        self.assertTrue(any('get-bucket-policy' in argv for argv in self.calls))
        self.assertTrue(any('get-role-policy' in argv for argv in self.calls))

    def test_changed_policy_digest_fails_before_apply(self):
        self.receipt['reviewed_bucket_policy_sha256'] = '0' * 64
        self.save_receipt()
        with self.assertRaisesRegex(ValueError, 'policy documents changed'):
            helper.execute(self.receipt_path, run=self.run_command)
        self.assertFalse(any(argv[0] == 'terraform' and 'apply' in argv for argv in self.calls))

    def test_bound_checkout_inputs_state_and_caller_fail_before_apply(self):
        source_path = self.root / self.sources[0]
        provider_path = self.root / 'terraform/chain-protected-store/.terraform.lock.hcl'
        config_raw = self.config_path.read_bytes()
        source_raw, provider_raw, plan_raw = source_path.read_bytes(), provider_path.read_bytes(), self.plan.read_bytes()
        checks = [
            ('plan', lambda: self.plan.write_text('changed plan'), lambda: self.plan.write_bytes(plan_raw)),
            ('config', lambda: self.config_path.write_bytes(config_raw + b' '), lambda: self.config_path.write_bytes(config_raw)),
            ('provider', lambda: provider_path.write_text('changed provider'), lambda: provider_path.write_bytes(provider_raw)),
            ('source', lambda: source_path.write_text('changed source'), lambda: source_path.write_bytes(source_raw)),
            ('state', lambda: self.state.write_text('{}'), lambda: self.state.unlink(missing_ok=True)),
        ]
        for name, change, restore in checks:
            with self.subTest(name=name):
                self.calls.clear(); change()
                with self.assertRaises(ValueError): helper.execute(self.receipt_path, run=self.run_command)
                self.assertFalse(any(argv[0] == 'terraform' and 'apply' in argv for argv in self.calls))
                restore()
        for field in ('dirty', 'bad_caller', 'bad_revision'):
            with self.subTest(name=field):
                self.calls.clear(); setattr(self, field, True)
                with self.assertRaises(ValueError): helper.execute(self.receipt_path, run=self.run_command)
                self.assertFalse(any(argv[0] == 'terraform' and 'apply' in argv for argv in self.calls))
                setattr(self, field, False)

    def test_invalid_saved_plan_fails_before_apply(self):
        with mock.patch.object(helper.review, 'validate', side_effect=ValueError('unsafe')):
            with self.assertRaisesRegex(ValueError, 'unsafe'):
                helper.execute(self.receipt_path, run=self.run_command)
        self.assertFalse(any(argv[0] == 'terraform' and 'apply' in argv for argv in self.calls))

    def test_failed_post_apply_control_requires_reconciliation(self):
        self.bad_post = 'public-access'
        with mock.patch.object(helper.review, 'validate', return_value=True):
            with self.assertRaisesRegex(ValueError, 'reconcile state'):
                helper.execute(self.receipt_path, run=self.run_command)
        self.assertTrue(any(argv[0] == 'terraform' and 'apply' in argv for argv in self.calls))


if __name__ == '__main__':
    unittest.main()

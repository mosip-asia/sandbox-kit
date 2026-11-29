import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import apply_chain_key as helper


class ApplyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        helper.ROOT = self.root
        self.sources = ['terraform/chain-protected-key/main.tf', 'terraform/modules/chain-protected-key/main.tf',
                        'scripts/operations/plan_chain_store.py', 'scripts/operations/apply_chain_key.py',
                        'scripts/operations/review_chain_store_plan.py',
                        'scripts/implementation/kit_environments.py', 'terraform/modules/kit-environments/main.tf']
        for p in self.sources + ['terraform/chain-protected-key/.terraform.lock.hcl', 'config.json', 'plan']:
            path = self.root / p
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(p)
        self.arn = 'arn:aws:kms:ap-south-1:123456789012:key/one'
        self.caller = 'arn:aws:iam::123456789012:user/owner'
        self.receipt = {'phase': 'key', 'account': '123456789012', 'caller_arn': self.caller,
            'state': {'path': str(self.root / 'state'), 'sha256': None, 'lineage': None, 'serial': None},
            'plan_sha256': helper.digest(self.root / 'plan'), 'config_sha256': helper.digest(self.root / 'config.json'),
            'provider_lock_sha256': helper.digest(self.root / 'terraform/chain-protected-key/.terraform.lock.hcl'),
            'source_sha256': {p: helper.digest(self.root / p) for p in self.sources},
            'kit_revision': 'a' * 40, 'environment': 'testenv', 'region': 'ap-south-1', 'profile': 'fixture',
            'config_path': str(self.root / 'config.json'), 'plan_path': str(self.root / 'plan')}
        self.receipt_path = self.root / 'receipt'
        self.receipt_path.write_text(json.dumps(self.receipt))
        self.calls = []
        self.dirty = False
        self.bad_caller = False
        self.bad_post = False
        self.policy = {'Version': '2012-10-17', 'Statement': [{'Sid': 'EnableAccountAdministration', 'Effect': 'Allow',
            'Principal': {'AWS': 'arn:aws:iam::123456789012:root'}, 'Action': 'kms:*', 'Resource': '*'}]}

    def run_command(self, argv, **kwargs):
        self.calls.append(argv)
        if 'rev-parse' in argv: result = 'a' * 40
        elif 'status' in argv and argv[0] == 'git': result = ' M source' if self.dirty else ''
        elif 'get-caller-identity' in argv: result = json.dumps({'Account': '123456789012', 'Arn': 'wrong' if self.bad_caller else self.caller})
        elif 'show' in argv: result = '{}'
        elif 'output' in argv and argv[0] == 'terraform': result = json.dumps({'kms_key_arn': {'value': self.arn}})
        elif 'describe-key' in argv: result = json.dumps({'KeyMetadata': {'Arn': self.arn, 'AWSAccountId': '123456789012',
            'KeyState': 'Disabled' if self.bad_post else 'Enabled', 'KeyManager': 'CUSTOMER', 'KeyUsage': 'ENCRYPT_DECRYPT',
            'KeySpec': 'SYMMETRIC_DEFAULT', 'MultiRegion': False, 'Description': 'Protected chain store for testenv'}})
        elif 'get-key-policy' in argv: result = json.dumps({'Policy': json.dumps(self.policy)})
        elif 'get-key-rotation-status' in argv: result = json.dumps({'KeyRotationEnabled': True})
        else: result = ''
        return subprocess.CompletedProcess(argv, 0, stdout=result.encode())

    def execute(self):
        with mock.patch.object(helper.review, 'validate_key_plan', return_value=True) as gate:
            result = helper.execute(self.receipt_path, run=self.run_command)
        gate.assert_called_once()
        return result

    def test_apply_saved_binary_and_verify_kms(self):
        self.assertEqual(self.execute(), self.arn)
        apply = [x for x in self.calls if 'apply' in x]
        self.assertEqual(len(apply), 1)
        self.assertEqual(apply[0][-1], str(self.root / 'plan'))
        self.assertFalse(any('-lock=false' in x for x in apply[0]))
        self.assertTrue(any('get-key-policy' in x for x in self.calls))

    def test_changed_inputs_identity_and_dirty_tree_stop_before_apply(self):
        for condition in ('dirty', 'bad_caller', 'plan', 'state', 'extra_tf'):
            with self.subTest(condition=condition):
                self.calls.clear()
                with tempfile.TemporaryDirectory():
                    if condition in ('dirty', 'bad_caller'): setattr(self, condition, True)
                    elif condition == 'plan': (self.root / 'plan').write_text('changed')
                    elif condition == 'state': (self.root / 'state').write_text('{}')
                    else: (self.root / 'terraform/chain-protected-key/extra.tf').write_text('')
                    with self.assertRaises(ValueError): self.execute()
                    self.assertFalse(any('apply' in x for x in self.calls))
                    self.dirty = self.bad_caller = False
                    (self.root / 'plan').write_text('plan')
                    (self.root / 'state').unlink(missing_ok=True)
                    (self.root / 'terraform/chain-protected-key/extra.tf').unlink(missing_ok=True)

    def test_post_apply_verification_failure_requires_reconciliation(self):
        self.bad_post = True
        with self.assertRaisesRegex(ValueError, 'reconcile'): self.execute()
        self.assertTrue(any('apply' in x for x in self.calls))


if __name__ == '__main__': unittest.main()

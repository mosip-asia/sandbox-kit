import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
import review_chain_store_plan as gate


class ReviewStorePlanTests(unittest.TestCase):
    def setUp(self):
        self.bucket_policy, self.role_policy = gate.expected_policies('protected', 'sandboxkit-actions-env-testenv', '123456789012', 'testenv', 'state-bucket', 'shared-base', 'arn:aws:kms:ap-south-1:123456789012:key/1234')
        self.kw = dict(module_address='module.store', bucket='protected', role='sandboxkit-actions-env-testenv', account='123456789012', environment='testenv', state_bucket='state-bucket', shared_base='shared-base', reviewed_bucket_policy=self.bucket_policy, reviewed_role_policy=self.role_policy, kms_key_arn='arn:aws:kms:ap-south-1:123456789012:key/1234')
        self.plan = {'resource_changes': []}
        for kind in gate._RESOURCE_TYPES:
            name = 'runner' if kind == 'aws_iam_role_policy' else 'store'
            after = {}
            if kind == 'aws_s3_bucket': after = {'bucket': 'protected'}
            if kind == 'aws_iam_role_policy': after = {'role': 'sandboxkit-actions-env-testenv', 'policy': self.role_policy}
            if kind == 'aws_s3_bucket_policy': after = {'policy': self.bucket_policy}
            if kind == 'aws_kms_key': after = {'enable_key_rotation': True, 'arn': 'arn:aws:kms:ap-south-1:123456789012:key/1234'}
            if kind == 'aws_s3_bucket_versioning': after = {'versioning_configuration': [{'status': 'Enabled'}]}
            if kind == 'aws_s3_bucket_public_access_block': after = dict.fromkeys(('block_public_acls', 'block_public_policy', 'ignore_public_acls', 'restrict_public_buckets'), True)
            if kind == 'aws_s3_bucket_server_side_encryption_configuration': after = {'rule': [{'apply_server_side_encryption_by_default': [{'sse_algorithm': 'aws:kms', 'kms_master_key_id': 'arn:aws:kms:ap-south-1:123456789012:key/1234'}]}]}
            if kind in ('aws_s3_bucket_policy', 'aws_s3_bucket_versioning', 'aws_s3_bucket_public_access_block', 'aws_s3_bucket_server_side_encryption_configuration'): after['bucket'] = 'protected'
            self.plan['resource_changes'].append({'address': 'module.store.' + kind + '.' + name, 'type': kind,
                                                  'change': {'actions': ['create'], 'after': after}})

    def test_reviewed_plan(self):
        self.assertTrue(gate.validate(self.plan, **self.kw))

    def test_allows_only_the_exact_verifier_read_policy_upgrade(self):
        plan = copy.deepcopy(self.plan)
        row = next(item for item in plan['resource_changes'] if item['type'] == 'aws_iam_role_policy')
        _, previous = gate.expected_policies(self.kw['bucket'], self.kw['role'], self.kw['account'],
            self.kw['environment'], self.kw['state_bucket'], self.kw['shared_base'], self.kw['kms_key_arn'],
            include_verifier_reads=False)
        row['change'].update(actions=['update'], before={'role': self.kw['role'], 'policy': previous})
        self.assertTrue(gate.validate(plan, **self.kw))
        row['change']['after']['policy']['Statement'].append(
            {'Effect': 'Allow', 'Action': '*', 'Resource': '*'})
        with self.assertRaises(ValueError):
            gate.validate(plan, **self.kw)

    def test_allows_only_the_exact_immutable_cache_bucket_policy_migration(self):
        plan = copy.deepcopy(self.plan)
        row = next(item for item in plan['resource_changes'] if item['type'] == 'aws_s3_bucket_policy')
        old = copy.deepcopy(self.bucket_policy)
        old['Statement'] = [statement for statement in old['Statement']
                            if statement.get('Sid') != 'DenyMasterdataCacheOverwrite']
        row['change'].update(actions=['update'], before={'bucket': self.kw['bucket'], 'policy': old})
        self.assertTrue(gate.validate(plan, **self.kw))
        statement = next(row for row in self.bucket_policy['Statement']
                         if row.get('Sid') == 'DenyMasterdataCacheOverwrite')
        self.assertEqual(statement['Resource'],
                         'arn:aws:s3:::protected/environments/*/cache/masterdata-contract/*')
        self.assertEqual(statement['Condition'], {'StringNotEquals': {'s3:if-none-match': '*'}})
        row['change']['before']['policy']['Statement'].append(
            {'Effect': 'Deny', 'Principal': '*', 'Action': 's3:PutObject', 'Resource': '*'})
        with self.assertRaises(ValueError):
            gate.validate(plan, **self.kw)

    def test_shared_reads_are_exact_and_regional(self):
        statements = self.role_policy['Statement']
        bucket = next(row for row in statements if 's3:GetEncryptionConfiguration' in row['Action'] and row['Resource'] == 'arn:aws:s3:::state-bucket')
        self.assertEqual(bucket['Resource'], 'arn:aws:s3:::state-bucket')
        self.assertEqual(bucket['Action'], ['s3:GetBucketVersioning', 's3:GetEncryptionConfiguration'])
        ec2 = next(row for row in statements if 'ec2:DescribeVpcs' in row['Action'])
        self.assertEqual(ec2['Action'], ['ec2:DescribeVpcs', 'ec2:DescribeSubnets'])
        self.assertEqual(ec2['Condition'], {'StringEquals': {'aws:RequestedRegion': 'ap-south-1'}})
        self.assertIn({'Effect': 'Allow', 'Action': ['s3:GetObject'], 'Resource': 'arn:aws:s3:::state-bucket/shared/shared-base/base/terraform.tfstate'}, statements)

    def test_store_verifier_reads_are_scoped_to_its_bucket_key_and_role(self):
        store = next(row for row in self.role_policy['Statement'] if 's3:GetBucketAcl' in row['Action'])
        key = next(row for row in self.role_policy['Statement'] if 'kms:GetKeyPolicy' in row['Action'])
        role = next(row for row in self.role_policy['Statement'] if 'iam:GetRolePolicy' in row['Action'])
        self.assertEqual(store['Resource'], 'arn:aws:s3:::protected')
        self.assertEqual(key['Resource'], 'arn:aws:kms:ap-south-1:123456789012:key/1234')
        self.assertEqual(role['Resource'], 'arn:aws:iam::123456789012:role/sandboxkit-actions-env-testenv')

    def test_rejects_reviewed_extra_permission(self):
        bad = copy.deepcopy(self.kw)
        bad['reviewed_role_policy']['Statement'].append({'Effect': 'Allow', 'Action': '*', 'Resource': '*'})
        with self.assertRaises(ValueError):
            gate.validate(self.plan, **bad)

    def test_cleanup_allows_only_scoped_role_policy(self):
        kwargs = {k: self.kw[k] for k in ('module_address', 'bucket', 'role', 'account', 'environment', 'state_bucket', 'shared_base', 'kms_key_arn')}
        kwargs.update(cleanup_role='cleanup', generation='gen-1')
        prefix = 'environments/testenv/generations/gen-1/generated-secrets/*'
        arn = 'arn:aws:s3:::protected'
        policy = {'Version': '2012-10-17', 'Statement': self.bucket_policy['Statement'][:-1] + [
            {'Sid': 'DenyDeletionExceptCleanupRole', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:DeleteObject', 's3:DeleteObjectVersion'], 'Resource': arn + '/*', 'Condition': {'ArnNotEquals': {'aws:PrincipalArn': 'arn:aws:iam::123456789012:role/cleanup'}}},
            {'Sid': 'DenyWritesDuringCleanup', 'Effect': 'Deny', 'Principal': '*', 'Action': 's3:PutObject', 'Resource': arn + '/*'}]}
        scoped = {'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': ['s3:ListBucketVersions'], 'Resource': arn, 'Condition': {'StringLike': {'s3:prefix': [prefix]}}}, {'Effect': 'Allow', 'Action': ['s3:DeleteObjectVersion'], 'Resource': arn + '/' + prefix}]}
        bucket_row = {'address': 'module.store.aws_s3_bucket_policy.store', 'type': 'aws_s3_bucket_policy', 'change': {'actions': ['update'], 'before': {'bucket': 'protected', 'policy': self.bucket_policy}, 'after': {'bucket': 'protected', 'policy': policy}}}
        role_row = {'address': 'module.store.aws_iam_role_policy.cleanup[0]', 'type': 'aws_iam_role_policy', 'change': {'actions': ['create'], 'after': {'role': 'cleanup', 'policy': scoped}}}
        plan = {'resource_changes': [bucket_row, role_row]}
        self.assertTrue(gate.validate_cleanup_plan(plan, **kwargs))
        scoped['Statement'][1]['Resource'] = arn + '/*'
        with self.assertRaises(ValueError): gate.validate_cleanup_plan(plan, **kwargs)

    def test_key_only_plan_and_unknown_policy(self):
        policy = {'Version': '2012-10-17', 'Statement': [{'Sid': 'EnableAccountAdministration', 'Effect': 'Allow', 'Principal': {'AWS': 'arn:aws:iam::123456789012:root'}, 'Action': 'kms:*', 'Resource': '*'}]}
        row = {'address': 'module.key.aws_kms_key.store', 'type': 'aws_kms_key', 'change': {'actions': ['create'], 'after': {'description': 'Protected chain store for testenv', 'enable_key_rotation': True, 'deletion_window_in_days': 30, 'is_enabled': True, 'multi_region': False, 'key_usage': 'ENCRYPT_DECRYPT', 'customer_master_key_spec': 'SYMMETRIC_DEFAULT', 'bypass_policy_lockout_safety_check': False, 'policy': policy}}}
        self.assertTrue(gate.validate_key_plan({'resource_changes': [row]}, module_address='module.key', environment='testenv', account='123456789012'))
        for field, bad in (('is_enabled', False), ('multi_region', True), ('key_usage', 'SIGN_VERIFY'),
                           ('customer_master_key_spec', 'RSA_2048'), ('bypass_policy_lockout_safety_check', True)):
            mutated = copy.deepcopy(row)
            mutated['change']['after'][field] = bad
            with self.subTest(field=field), self.assertRaises(ValueError):
                gate.validate_key_plan({'resource_changes': [mutated]}, module_address='module.key', environment='testenv', account='123456789012')
        mutated = copy.deepcopy(row)
        mutated['change']['after_unknown'] = {'is_enabled': True}
        with self.assertRaises(ValueError):
            gate.validate_key_plan({'resource_changes': [mutated]}, module_address='module.key', environment='testenv', account='123456789012')
        row['change']['after']['policy'] = None
        with self.assertRaises(ValueError):
            gate.validate_key_plan({'resource_changes': [row]}, module_address='module.key', environment='testenv', account='123456789012')

    def test_refuses_unknown_policy_and_unexpected_changes(self):
        for mutation in ('unknown', 'update', 'extra'):
            plan = copy.deepcopy(self.plan)
            if mutation == 'unknown':
                next(row for row in plan['resource_changes'] if row['type'] == 'aws_s3_bucket_policy')['change']['after']['policy'] = None
            elif mutation == 'update': plan['resource_changes'][0]['change']['actions'] = ['update']
            else: plan['resource_changes'].append({'address': 'aws_s3_bucket.extra', 'type': 'aws_s3_bucket'})
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                gate.validate(plan, **self.kw)


if __name__ == '__main__': unittest.main()

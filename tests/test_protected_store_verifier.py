import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import protected_store_verifier as verifier
import review_chain_store_plan as review


class ProtectedStoreVerifierTests(unittest.TestCase):
    def setUp(self):
        self.bucket = 'protected-store-fixture'
        self.account = '123456789012'
        self.environment = 'testenv'
        self.region = 'ap-south-1'
        self.role = 'sandboxkit-actions-env-testenv'
        self.kms_arn = f'arn:aws:kms:{self.region}:{self.account}:key/fixture'
        self.bucket_policy, self.role_policy = review.expected_policies(
            self.bucket, self.role, self.account, self.environment, 'state-bucket', 'shared-base', self.kms_arn)
        self.s3, self.iam, self.kms, self.sts = Mock(), Mock(), Mock(), Mock()
        self.sts.get_caller_identity.return_value = {'Account': self.account}
        self.s3.get_bucket_acl.return_value = {}
        self.s3.get_bucket_location.return_value = {'LocationConstraint': self.region}
        self.s3.get_bucket_versioning.return_value = {'Status': 'Enabled'}
        self.s3.get_bucket_encryption.return_value = {'ServerSideEncryptionConfiguration': {'Rules': [
            {'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'aws:kms', 'KMSMasterKeyID': self.kms_arn}}]}}
        self.s3.get_public_access_block.return_value = {'PublicAccessBlockConfiguration': {
            name: True for name in ('BlockPublicAcls', 'BlockPublicPolicy', 'IgnorePublicAcls', 'RestrictPublicBuckets')}}
        self.s3.get_bucket_policy.return_value = {'Policy': json.dumps(self.bucket_policy)}
        self.iam.list_role_policies.return_value = {'PolicyNames': ['store-policy']}
        self.iam.get_role_policy.return_value = {'PolicyDocument': self.role_policy}
        self.kms.describe_key.return_value = {'KeyMetadata': {
            'Arn': self.kms_arn, 'Enabled': True, 'KeyState': 'Enabled', 'KeyUsage': 'ENCRYPT_DECRYPT',
            'CustomerMasterKeySpec': 'SYMMETRIC_DEFAULT', 'MultiRegion': False, 'Origin': 'AWS_KMS',
            'Description': 'Protected chain store for ' + self.environment}}
        self.kms.get_key_rotation_status.return_value = {'KeyRotationEnabled': True}
        self.kms.get_key_policy.return_value = {'Policy': json.dumps({
            'Version': '2012-10-17', 'Statement': [{'Sid': 'EnableAccountAdministration', 'Effect': 'Allow',
                'Principal': {'AWS': f'arn:aws:iam::{self.account}:root'}, 'Action': 'kms:*', 'Resource': '*'}]})}

    def check(self):
        return verifier.verify(self.s3, self.iam, self.kms, self.sts, bucket=self.bucket,
            account=self.account, role=self.role, environment=self.environment,
            state_bucket='state-bucket', shared_base='shared-base', kms_key_arn=self.kms_arn,
            region=self.region)

    def test_accepts_exact_live_controls(self):
        self.assertIs(self.check(), True)

    def test_kms_key_is_bound_from_the_encrypted_bucket_when_not_supplied(self):
        self.assertIs(verifier.verify(self.s3, self.iam, self.kms, self.sts,
            bucket=self.bucket, account=self.account, role=self.role, environment=self.environment,
            state_bucket='state-bucket', shared_base='shared-base', region=self.region), True)
        self.s3.get_bucket_encryption.return_value['ServerSideEncryptionConfiguration']['Rules'][0]['ApplyServerSideEncryptionByDefault']['KMSMasterKeyID'] = 'arn:aws:kms:us-east-1:123456789012:key/other'
        self.assertIs(verifier.verify(self.s3, self.iam, self.kms, self.sts,
            bucket=self.bucket, account=self.account, role=self.role, environment=self.environment,
            state_bucket='state-bucket', shared_base='shared-base', region=self.region), False)

    def test_rejects_policy_drift(self):
        changed = dict(self.bucket_policy)
        changed['Statement'] = changed['Statement'][:-1]
        self.s3.get_bucket_policy.return_value = {'Policy': json.dumps(changed)}
        self.assertIs(self.check(), False)

    def test_expected_owner_is_bound_to_each_s3_metadata_read(self):
        self.assertIs(self.check(), True)
        for name in ('get_bucket_acl', 'get_bucket_location', 'get_bucket_versioning',
                     'get_bucket_encryption', 'get_public_access_block', 'get_bucket_policy'):
            self.assertEqual(getattr(self.s3, name).call_args.kwargs['ExpectedBucketOwner'], self.account)

    def test_wrong_bucket_owner_fails_closed(self):
        self.s3.get_bucket_acl.side_effect = RuntimeError('wrong expected bucket owner')
        self.assertIs(self.check(), False)

    def test_finds_the_exact_store_policy_among_other_role_policies(self):
        self.iam.list_role_policies.return_value = {'PolicyNames': ['unrelated', 'store-policy']}
        self.iam.get_role_policy.side_effect = lambda RoleName, PolicyName: {
            'PolicyDocument': self.role_policy if PolicyName == 'store-policy' else
            {'Version': '2012-10-17', 'Statement': []}}
        self.assertIs(self.check(), True)
        self.iam.list_role_policies.return_value = {'PolicyNames': ['store-policy', 'duplicate-store-policy']}
        self.iam.get_role_policy.side_effect = lambda RoleName, PolicyName: {'PolicyDocument': self.role_policy}
        self.assertIs(self.check(), False)

    def test_aws_read_error_fails_closed(self):
        self.s3.get_bucket_versioning.side_effect = RuntimeError('sensitive detail')
        self.assertIs(self.check(), False)

    def test_rejects_key_without_rotation(self):
        self.kms.get_key_rotation_status.return_value = {'KeyRotationEnabled': False}
        self.assertIs(self.check(), False)


if __name__ == '__main__':
    unittest.main()

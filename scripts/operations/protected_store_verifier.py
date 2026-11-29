"""Read-only, fail-closed verification of an applied protected chain store.

Pass boto3 S3, IAM, KMS, and STS clients plus the reviewed scope. The verifier
returns True only when live controls exactly match the reviewed policy model.
It never prints or returns AWS response values.
"""
import json
import re

import review_chain_store_plan as review


def _document(value):
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, dict):
        raise ValueError('Policy document is unavailable')
    return value


def verify(s3, iam, kms, sts, *, bucket, account, role, environment,
           state_bucket, shared_base, region, kms_key_arn=None):
    """Verify live AWS storage protection; return False on any read or drift error."""
    try:
        identity = sts.get_caller_identity()
        if identity.get('Account') != account:
            return False

        # ExpectedBucketOwner binds every S3 metadata read to the registered account.
        expected = {'ExpectedBucketOwner': account}
        s3.get_bucket_acl(Bucket=bucket, **expected)
        location = s3.get_bucket_location(Bucket=bucket, **expected).get('LocationConstraint') or 'us-east-1'
        if location != region:
            return False

        versioning = s3.get_bucket_versioning(Bucket=bucket, **expected)
        if versioning.get('Status') != 'Enabled':
            return False
        encryption = s3.get_bucket_encryption(Bucket=bucket, **expected)
        rules = encryption.get('ServerSideEncryptionConfiguration', {}).get('Rules', [])
        if len(rules) != 1:
            return False
        default = rules[0].get('ApplyServerSideEncryptionByDefault', {})
        observed_key = default.get('KMSMasterKeyID')
        if (default.get('SSEAlgorithm') != 'aws:kms' or
                not isinstance(observed_key, str) or
                rules[0].get('BucketKeyEnabled') is True):
            return False
        if kms_key_arn is not None and observed_key != kms_key_arn:
            return False
        kms_key_arn = observed_key
        if not re.fullmatch(r'arn:aws:kms:' + re.escape(region) + ':' +
                            re.escape(account) + r':key/[a-zA-Z0-9-]+', kms_key_arn):
            return False
        expected_bucket, expected_role = review.expected_policies(
            bucket, role, account, environment, state_bucket, shared_base, kms_key_arn)

        public = s3.get_public_access_block(Bucket=bucket, **expected).get('PublicAccessBlockConfiguration', {})
        if any(public.get(name) is not True for name in
               ('BlockPublicAcls', 'BlockPublicPolicy', 'IgnorePublicAcls', 'RestrictPublicBuckets')):
            return False
        actual_bucket = _document(s3.get_bucket_policy(Bucket=bucket, **expected)['Policy'])
        if actual_bucket != expected_bucket:
            return False

        names = iam.list_role_policies(RoleName=role).get('PolicyNames', [])
        if not isinstance(names, list) or any(not isinstance(name, str) or not name for name in names):
            return False
        matching = 0
        for name in names:
            actual_role = _document(iam.get_role_policy(
                RoleName=role, PolicyName=name)['PolicyDocument'])
            matching += actual_role == expected_role
        if matching != 1:
            return False

        key = kms.describe_key(KeyId=kms_key_arn).get('KeyMetadata', {})
        if (key.get('Arn') != kms_key_arn or key.get('Enabled') is not True or
                key.get('KeyState') != 'Enabled' or key.get('KeyUsage') != 'ENCRYPT_DECRYPT' or
                key.get('CustomerMasterKeySpec') != 'SYMMETRIC_DEFAULT' or
                key.get('MultiRegion') is not False or key.get('Origin') != 'AWS_KMS' or
                key.get('Description') != 'Protected chain store for ' + environment):
            return False
        if kms.get_key_rotation_status(KeyId=kms_key_arn).get('KeyRotationEnabled') is not True:
            return False
        key_policy = _document(kms.get_key_policy(KeyId=kms_key_arn, PolicyName='default')['Policy'])
        expected_key_policy = {
            'Version': '2012-10-17',
            'Statement': [{'Sid': 'EnableAccountAdministration', 'Effect': 'Allow',
                           'Principal': {'AWS': 'arn:aws:iam::' + account + ':root'},
                           'Action': 'kms:*', 'Resource': '*'}],
        }
        return key_policy == expected_key_policy
    except Exception:
        # Access denied, missing resources, malformed documents, and transient
        # AWS errors all fail closed without exposing response contents.
        return False

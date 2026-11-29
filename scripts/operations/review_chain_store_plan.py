"""Fail-closed comparison of a protected-store saved plan with reviewed policies.

The independently reviewed policy documents are mandatory inputs. This is a
plan-shape and byte-equivalent policy gate, not an effective IAM/bucket audit.
Initial plans with unknown policy documents cannot pass this gate.
"""
import json
import copy
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
import kit_environments as ke

_RESOURCE_TYPES = {
    'aws_s3_bucket', 'aws_s3_bucket_public_access_block',
    'aws_s3_bucket_versioning', 'aws_s3_bucket_server_side_encryption_configuration',
    'aws_s3_bucket_policy', 'aws_iam_role_policy',
}


def _document(value):
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, dict) or value.get('Version') != '2012-10-17' or not isinstance(value.get('Statement'), list):
        raise ValueError('A concrete reviewed policy document is required')
    return value


def expected_policies(bucket, role, account, environment, state_bucket, shared_base, kms,
                      *, include_verifier_reads=True, readers=None):
    """Construct the complete normal-operation policy from trusted scope.

    readers: role names (same account) that may also read objects; defaults to aws.store_reader_roles of the config."""
    import re
    if readers is None:
        readers = ke.load().get('aws', {}).get('store_reader_roles', [])
    if (not re.fullmatch(r'[0-9]{12}', account) or
        not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', environment) or
        not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', shared_base) or
        role != ke.ROLE_PREFIX + '-env-' + environment or bucket == state_bucket or
        any(not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', x) for x in (bucket, state_bucket)) or
        not re.fullmatch(r'arn:aws:kms:[a-z0-9-]+:' + account + r':key/[a-zA-Z0-9-]+', kms)):
        raise ValueError('Invalid trusted scope')
    arn = 'arn:aws:s3:::' + bucket
    obj = arn + '/*'
    prefix = 'environments/' + environment
    def deny(sid, action, resource, condition=None):
        row = dict(Sid=sid, Effect='Deny', Principal='*', Action=action, Resource=resource)
        if condition is not None: row['Condition'] = condition
        return row
    bucket_statements = [
        deny('DenyInsecureTransport', 's3:*', [arn, obj], {'Bool': {'aws:SecureTransport': 'false'}}),
        deny('DenyVersioningChanges', 's3:PutBucketVersioning', arn),
        deny('DenyUnconditionalWrites', 's3:PutObject', obj, {'Null': {'s3:if-none-match': 'true', 's3:if-match': 'true'}}),
        deny('DenyMasterdataCacheOverwrite', 's3:PutObject', arn + '/environments/*/cache/masterdata-contract/*', {'StringNotEquals': {'s3:if-none-match': '*'}}),
        deny('DenySecretOverwrite', 's3:PutObject', arn + '/environments/*/generations/*/generated-secrets/*', {'StringNotEquals': {'s3:if-none-match': '*'}}),
        deny('DenyWrongEncryption', 's3:PutObject', obj, {'StringNotEquals': {'s3:x-amz-server-side-encryption': 'aws:kms'}}),
        deny('DenyWrongKey', 's3:PutObject', obj, {'StringNotEquals': {'s3:x-amz-server-side-encryption-aws-kms-key-id': kms}}),
        deny('DenyOtherObjectReaders', ['s3:GetObject', 's3:GetObjectVersion'], obj, {'ArnNotEquals': {'aws:PrincipalArn': ['arn:aws:iam::' + account + ':role/' + name for name in [role] + sorted(readers)]}}),
        deny('DenyOtherObjectWriters', 's3:PutObject', obj, {'ArnNotEquals': {'aws:PrincipalArn': 'arn:aws:iam::' + account + ':role/' + role}}),
        deny('DenyDeletion', ['s3:DeleteObject', 's3:DeleteObjectVersion'], obj),
    ]
    def allow(actions, resource, condition=None):
        row = dict(Effect='Allow', Action=actions, Resource=resource)
        if condition is not None: row['Condition'] = condition
        return row
    role_arn = 'arn:aws:iam::' + account + ':role/' + role
    bucket_reads = ['s3:GetBucketVersioning']
    key_reads = []
    role_reads = []
    if include_verifier_reads:
        bucket_reads += ['s3:GetBucketAcl', 's3:GetBucketLocation', 's3:GetEncryptionConfiguration',
                         's3:GetBucketPublicAccessBlock', 's3:GetBucketPolicy']
        key_reads = ['kms:DescribeKey', 'kms:GetKeyRotationStatus', 'kms:GetKeyPolicy']
        role_reads = ['iam:ListRolePolicies', 'iam:GetRolePolicy']
    role_statements = [
        allow(bucket_reads, arn),
        allow(['s3:ListBucketVersions'], arn, {'StringLike': {'s3:prefix': [prefix + '/*']}}),
        allow(['s3:GetObject', 's3:GetObjectVersion', 's3:PutObject'], arn + '/' + prefix + '/*'),
        allow(['kms:Decrypt', 'kms:GenerateDataKey'], kms),
        *([allow(key_reads, kms)] if key_reads else []),
        *([allow(role_reads, role_arn)] if role_reads else []),
        allow(['s3:GetBucketVersioning', 's3:GetEncryptionConfiguration'], 'arn:aws:s3:::' + state_bucket),
        allow(['s3:GetObject'], 'arn:aws:s3:::' + state_bucket + '/shared/' + shared_base + '/base/terraform.tfstate'),
        allow(['ec2:DescribeVpcs', 'ec2:DescribeSubnets'], '*', {'StringEquals': {'aws:RequestedRegion': kms.split(':')[3]}}),
    ]
    return ({'Version': '2012-10-17', 'Statement': bucket_statements}, {'Version': '2012-10-17', 'Statement': role_statements})


def validate_key_plan(plan, *, module_address, environment, account):
    changes = plan.get('resource_changes', [])
    if len(changes) != 1:
        raise ValueError('Key plan must contain exactly one resource')
    row = changes[0]
    change = row.get('change', {})
    after = change.get('after') or {}
    if (row.get('address') != module_address + '.aws_kms_key.store' or row.get('type') != 'aws_kms_key' or
        change.get('actions') not in (['create'], ['no-op']) or
        after.get('description') != 'Protected chain store for ' + environment or
        after.get('enable_key_rotation') is not True or after.get('deletion_window_in_days') != 30 or
        after.get('is_enabled') is not True or after.get('multi_region') is not False or
        after.get('key_usage') != 'ENCRYPT_DECRYPT' or
        after.get('customer_master_key_spec') != 'SYMMETRIC_DEFAULT' or
        after.get('bypass_policy_lockout_safety_check') is not False or
        any((change.get('after_unknown') or {}).get(name) not in (None, False) for name in
            ('description', 'enable_key_rotation', 'deletion_window_in_days', 'is_enabled',
             'multi_region', 'key_usage', 'customer_master_key_spec', 'bypass_policy_lockout_safety_check', 'policy')) or
        _document(after.get('policy')) != {'Version': '2012-10-17', 'Statement': [{'Sid': 'EnableAccountAdministration', 'Effect': 'Allow', 'Principal': {'AWS': 'arn:aws:iam::' + account + ':root'}, 'Action': 'kms:*', 'Resource': '*'}]}):
        raise ValueError('Unsafe key plan')
    return True


def _same_statements(a, b):
    key = lambda doc: sorted(json.dumps(r, sort_keys=True) for r in doc.get('Statement', []))
    return a.get('Version') == b.get('Version') and key(a) == key(b)


def validate(plan, *, module_address, bucket, role, account, environment, state_bucket, shared_base, reviewed_bucket_policy, reviewed_role_policy, kms_key_arn):
    """Compare the only allowed creates/no-ops and the two independently reviewed policies."""
    if not isinstance(module_address, str) or not module_address.startswith('module.'):
        raise ValueError('Exact module address required')
    expected = {module_address + '.' + kind + ('.runner' if kind == 'aws_iam_role_policy' else '.store'): kind
                for kind in _RESOURCE_TYPES}
    expected_bucket, expected_role = expected_policies(bucket, role, account, environment, state_bucket, shared_base, kms_key_arn)
    found = {}
    for change in plan.get('resource_changes', []):
        address, kind = change.get('address'), change.get('type')
        if address not in expected or expected[address] != kind or address in found:
            raise ValueError('Unexpected or duplicate resource')
        body = change.get('change', {})
        after = body.get('after')
        if not isinstance(after, dict):
            raise ValueError('Missing planned values')
        actions = body.get('actions')
        if actions == ['update'] and kind == 'aws_s3_bucket_policy':
            before = body.get('before') or {}
            previous_bucket = copy.deepcopy(expected_bucket)
            previous_bucket['Statement'] = [row for row in previous_bucket['Statement']
                                            if row.get('Sid') != 'DenyMasterdataCacheOverwrite']
            # Before the reader grant one rule denied reads and writes to everyone but the runner role.
            combined = {'Sid': 'DenyOtherObjectPrincipals', 'Effect': 'Deny', 'Principal': '*',
                        'Action': ['s3:GetObject', 's3:GetObjectVersion', 's3:PutObject'],
                        'Resource': 'arn:aws:s3:::' + bucket + '/*',
                        'Condition': {'ArnNotEquals': {'aws:PrincipalArn': 'arn:aws:iam::' + account + ':role/' + role}}}
            split = [row for row in previous_bucket['Statement']
                     if row.get('Sid') in ('DenyOtherObjectReaders', 'DenyOtherObjectWriters')]
            before_doc = _document(before.get('policy'))
            options = [previous_bucket]
            options.append({**previous_bucket, 'Statement': [row for row in previous_bucket['Statement'] if row not in split] + [combined]})
            options.append({**expected_bucket, 'Statement': [row for row in expected_bucket['Statement'] if row not in split] + [combined]})
            if (not any(_same_statements(before_doc, option) for option in options) or
                    _document(after.get('policy')) != expected_bucket or
                    before.get('bucket') != bucket or after.get('bucket') != bucket):
                raise ValueError('Bucket policy update is not the exact immutable-cache migration')
        elif actions == ['update'] and kind == 'aws_iam_role_policy':
            before = body.get('before') or {}
            _, previous_role = expected_policies(
                bucket, role, account, environment, state_bucket, shared_base, kms_key_arn,
                include_verifier_reads=False)
            if (_document(before.get('policy')) != previous_role or
                    _document(after.get('policy')) != expected_role or
                    before.get('role') != role or after.get('role') != role):
                raise ValueError('Role policy update is not the exact verifier-read migration')
        elif actions not in (['create'], ['no-op']):
            raise ValueError('Plan changes or removes an existing resource')
        found[address] = after
    if set(found) != set(expected):
        raise ValueError('Incomplete protected-store plan')
    get = lambda kind: found[module_address + '.' + kind + ('.runner' if kind == 'aws_iam_role_policy' else '.store')]
    if get('aws_s3_bucket').get('bucket') != bucket or get('aws_iam_role_policy').get('role') != role:
        raise ValueError('Bucket or role differs from review')
    if _document(reviewed_bucket_policy) != expected_bucket or _document(reviewed_role_policy) != expected_role:
        raise ValueError('Reviewed policy exceeds or differs from the permitted policy')
    if _document(get('aws_s3_bucket_policy').get('policy')) != expected_bucket:
        raise ValueError('Bucket policy differs from review')
    if _document(get('aws_iam_role_policy').get('policy')) != expected_role:
        raise ValueError('Role policy differs from review')
    block = get('aws_s3_bucket_public_access_block')
    if any(block.get(name) is not True for name in ('block_public_acls', 'block_public_policy', 'ignore_public_acls', 'restrict_public_buckets')):
        raise ValueError('Public access block is incomplete')
    versioning = get('aws_s3_bucket_versioning').get('versioning_configuration')
    if not isinstance(versioning, list) or len(versioning) != 1 or versioning[0].get('status') != 'Enabled':
        raise ValueError('Versioning is not enabled')
    encryption = get('aws_s3_bucket_server_side_encryption_configuration').get('rule')
    try:
        default = encryption[0]['apply_server_side_encryption_by_default'][0]
        if default['sse_algorithm'] != 'aws:kms' or default['kms_master_key_id'] != kms_key_arn:
            raise ValueError('Unexpected bucket encryption')
    except (KeyError, IndexError, TypeError):
        raise ValueError('Bucket encryption is unresolved') from None
    for kind in ('aws_s3_bucket_policy', 'aws_s3_bucket_versioning', 'aws_s3_bucket_public_access_block', 'aws_s3_bucket_server_side_encryption_configuration'):
        if get(kind).get('bucket') != bucket:
            raise ValueError('Resource is attached to a different bucket')
    return True


def validate_cleanup_plan(plan, *, module_address, bucket, role, account, environment,
                          state_bucket, shared_base, kms_key_arn, cleanup_role, generation):
    """Validate the sole policy update for an explicitly reviewed cleanup window.

    This checks plan shape and policy only; the caller must establish successful
    teardown, audit, quiescence and authorization for the named generation.
    """
    import re
    if (not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}', generation) or
        not re.fullmatch(r'[a-zA-Z0-9+=,.@_-]{1,64}', cleanup_role) or cleanup_role == role):
        raise ValueError('Invalid cleanup scope')
    normal, _ = expected_policies(bucket, role, account, environment, state_bucket, shared_base, kms_key_arn)
    cleanup = {'Version': '2012-10-17', 'Statement': normal['Statement'][:-1] + [
        {'Sid': 'DenyDeletionExceptCleanupRole', 'Effect': 'Deny', 'Principal': '*',
         'Action': ['s3:DeleteObject', 's3:DeleteObjectVersion'], 'Resource': 'arn:aws:s3:::' + bucket + '/*',
         'Condition': {'ArnNotEquals': {'aws:PrincipalArn': 'arn:aws:iam::' + account + ':role/' + cleanup_role}}},
        {'Sid': 'DenyWritesDuringCleanup', 'Effect': 'Deny', 'Principal': '*', 'Action': 's3:PutObject',
         'Resource': 'arn:aws:s3:::' + bucket + '/*'},
    ]}
    changes = [r for r in plan.get('resource_changes', []) if r.get('change', {}).get('actions') != ['no-op']]
    if len(changes) != 2:
        raise ValueError('Cleanup plan must contain the bucket policy update and scoped role policy')
    by_address = {r.get('address'): r for r in changes}
    row = by_address.get(module_address + '.aws_s3_bucket_policy.store', {})
    role_row = by_address.get(module_address + '.aws_iam_role_policy.cleanup[0]', {})
    change = row.get('change', {})
    role_change = role_row.get('change', {})
    prefix = 'environments/' + environment + '/generations/' + generation + '/generated-secrets/*'
    expected_role = {'Version': '2012-10-17', 'Statement': [
        {'Effect': 'Allow', 'Action': ['s3:ListBucketVersions'], 'Resource': 'arn:aws:s3:::' + bucket,
         'Condition': {'StringLike': {'s3:prefix': [prefix]}}},
        {'Effect': 'Allow', 'Action': ['s3:DeleteObjectVersion'], 'Resource': 'arn:aws:s3:::' + bucket + '/' + prefix},
    ]}
    if (row.get('type') != 'aws_s3_bucket_policy' or change.get('actions') != ['update'] or
        (change.get('before') or {}).get('bucket') != bucket or (change.get('after') or {}).get('bucket') != bucket or
        _document((change.get('before') or {}).get('policy')) != normal or
        _document((change.get('after') or {}).get('policy')) != cleanup or
        role_row.get('type') != 'aws_iam_role_policy' or role_change.get('actions') != ['create'] or
        (role_change.get('after') or {}).get('role') != cleanup_role or
        _document((role_change.get('after') or {}).get('policy')) != expected_role):
        raise ValueError('Unsafe cleanup policy change')
    return True

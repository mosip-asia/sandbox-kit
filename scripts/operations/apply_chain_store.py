#!/usr/bin/env python3
"""Apply one previously reviewed protected-store plan and verify its controls.

The receipt and saved plan are private local inputs. This command applies only
that binary plan, then reads back the bucket and managed role policy controls.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/operations'))
sys.path.insert(0, str(ROOT / 'scripts/implementation'))
import kit_environments as ke
import review_chain_store_plan as review


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def document_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def state_identity(path):
    if path.is_symlink():
        raise ValueError('State is a symlink')
    if not path.exists():
        return {'path': str(path), 'sha256': None, 'lineage': None, 'serial': None}
    if not path.is_file():
        raise ValueError('State is not a regular file')
    raw = path.read_bytes()
    state = json.loads(raw)
    if (not isinstance(state, dict) or not isinstance(state.get('lineage'), str) or not state['lineage'] or
            type(state.get('serial')) is not int or state['serial'] < 0):
        raise ValueError('Invalid state identity')
    return {'path': str(path), 'sha256': hashlib.sha256(raw).hexdigest(),
            'lineage': state['lineage'], 'serial': state['serial']}


def _find_resource(module, address):
    if not isinstance(module, dict):
        return None
    for resource in module.get('resources', []):
        if resource.get('address') == address:
            return resource
    for child in module.get('child_modules', []):
        found = _find_resource(child, address)
        if found is not None:
            return found
    return None


def execute(receipt_path, run=subprocess.run):
    receipt_path = Path(receipt_path).resolve(strict=True)
    receipt_bytes = receipt_path.read_bytes()
    receipt = json.loads(receipt_bytes)
    required = {'phase', 'account', 'caller_arn', 'state', 'plan_sha256', 'config_sha256', 'provider_lock_sha256',
                'source_sha256', 'kit_revision', 'environment', 'region', 'profile', 'config_path', 'plan_path',
                'bucket', 'kms_key_arn', 'reviewed_bucket_policy_sha256', 'reviewed_role_policy_sha256'}
    if not isinstance(receipt, dict) or set(receipt) != required or receipt['phase'] != 'store':
        raise ValueError('Invalid store plan receipt')
    state, plan, config_path = (Path(receipt['state']['path']), Path(receipt['plan_path']),
                                Path(receipt['config_path']))
    if (any(not path.is_absolute() or path.is_symlink() for path in (state, plan, config_path)) or
            state == plan or not plan.is_file() or not config_path.is_file()):
        raise ValueError('Canonical state, plan and config paths required')
    if str(state.resolve()) != str(state) or str(plan.resolve()) != str(plan) or str(config_path.resolve()) != str(config_path):
        raise ValueError('Canonical state, plan and config paths required')
    if not isinstance(receipt['state'], dict) or set(receipt['state']) != {'path', 'sha256', 'lineage', 'serial'}:
        raise ValueError('Invalid state binding')

    root = ROOT / 'terraform/chain-protected-store'
    module = ROOT / 'terraform/modules/chain-protected-store'
    kit_module = ROOT / 'terraform/modules/kit-environments'
    dirs = (root, module, kit_module)
    sources = {'terraform/chain-protected-store/main.tf', 'terraform/modules/chain-protected-store/main.tf',
               'scripts/operations/plan_chain_store.py', 'scripts/operations/apply_chain_store.py',
               'scripts/operations/review_chain_store_plan.py', 'scripts/implementation/kit_environments.py',
               'terraform/modules/kit-environments/main.tf'}
    if not isinstance(receipt['source_sha256'], dict) or set(receipt['source_sha256']) != sources:
        raise ValueError('Incorrect source binding')

    loaded_config = ke.load(config_path)
    if (ke.check(loaded_config) or receipt['environment'] not in loaded_config['environments'] or
            receipt['account'] != loaded_config['aws']['account_id'] or
            receipt['region'] != loaded_config['aws']['region'] or
            receipt['profile'] != loaded_config['aws']['profile']):
        raise ValueError('Registered scope mismatch')
    role = ke.identifiers(receipt['environment'], loaded_config)['role_name']
    expected_bucket_policy, expected_role_policy = review.expected_policies(
        receipt['bucket'], role, receipt['account'], receipt['environment'],
        loaded_config['aws']['state_bucket'], loaded_config['shared_base']['id'], receipt['kms_key_arn'])
    if (document_digest(expected_bucket_policy) != receipt['reviewed_bucket_policy_sha256'] or
            document_digest(expected_role_policy) != receipt['reviewed_role_policy_sha256']):
        raise ValueError('Reviewed policy documents changed')
    if not isinstance(receipt['caller_arn'], str) or not receipt['caller_arn']:
        raise ValueError('Reviewed caller required')

    env = {key: value for key, value in os.environ.items() if not (key.startswith('TF_VAR_') or key.startswith('TF_CLI_ARGS') or
           key in ('TF_WORKSPACE', 'TF_DATA_DIR', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_PROFILE', 'AWS_DEFAULT_PROFILE'))}
    env.update(AWS_PROFILE=receipt['profile'], AWS_DEFAULT_PROFILE=receipt['profile'], TF_IN_AUTOMATION='1')

    def command(argv, **kwargs):
        return run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                   check=True, timeout=300, **kwargs).stdout

    def verify_binding():
        if receipt_path.read_bytes() != receipt_bytes:
            raise ValueError('Receipt changed')
        revision = command(['git', '--no-optional-locks', '-C', str(ROOT), 'rev-parse', '--verify', 'HEAD']).decode().strip()
        if revision != receipt['kit_revision']:
            raise ValueError('Revision changed')
        if command(['git', '--no-optional-locks', '-C', str(ROOT), 'status', '--porcelain=v1', '--untracked-files=all']).strip():
            raise ValueError('Working tree is not clean')
        for directory in dirs:
            found = {path.name for path in directory.iterdir()
                     if path.name.endswith(('.tf', '.tf.json', '.auto.tfvars', '.auto.tfvars.json'))
                     or path.name in ('terraform.tfvars', 'terraform.tfvars.json')}
            if directory.is_symlink() or found != {'main.tf'} or (directory / 'main.tf').is_symlink():
                raise ValueError('Unexpected Terraform source')
        if any(digest(ROOT / path) != expected for path, expected in receipt['source_sha256'].items()):
            raise ValueError('Source changed')
        if (digest(root / '.terraform.lock.hcl') != receipt['provider_lock_sha256'] or
                digest(config_path) != receipt['config_sha256'] or digest(plan) != receipt['plan_sha256']):
            raise ValueError('Bound input changed')
        if state_identity(state) != receipt['state']:
            raise ValueError('State changed')
        identity = json.loads(command(['aws', '--profile', receipt['profile'], '--region', receipt['region'],
                                       '--no-cli-pager', 'sts', 'get-caller-identity', '--output', 'json']))
        if identity.get('Account') != receipt['account'] or identity.get('Arn') != receipt['caller_arn']:
            raise ValueError('Caller differs')
        if document_digest(expected_bucket_policy) != receipt['reviewed_bucket_policy_sha256'] or document_digest(expected_role_policy) != receipt['reviewed_role_policy_sha256']:
            raise ValueError('Reviewed policy documents changed')

    with tempfile.TemporaryDirectory() as tmp:
        env['TF_DATA_DIR'] = str(Path(tmp) / 'terraform-data')
        verify_binding()
        command(['terraform', '-chdir=' + str(root), 'init', '-backend-config=path=' + str(state),
                 '-input=false', '-lockfile=readonly'])
        plan_document = json.loads(command(['terraform', '-chdir=' + str(root), 'show', '-json', str(plan)]))
        review.validate(plan_document, module_address='module.store', bucket=receipt['bucket'], role=role,
                        account=receipt['account'], environment=receipt['environment'],
                        state_bucket=loaded_config['aws']['state_bucket'],
                        shared_base=loaded_config['shared_base']['id'],
                        reviewed_bucket_policy=expected_bucket_policy, reviewed_role_policy=expected_role_policy,
                        kms_key_arn=receipt['kms_key_arn'])
        verify_binding()
        command(['terraform', '-chdir=' + str(root), 'apply', '-input=false', '-no-color', str(plan)])
        state_document = json.loads(command(['terraform', '-chdir=' + str(root), 'show', '-json']))

    root_state = state_document.get('values', {}).get('root_module')
    bucket_resource = _find_resource(root_state, 'module.store.aws_s3_bucket.store')
    encryption_resource = _find_resource(root_state, 'module.store.aws_s3_bucket_server_side_encryption_configuration.store')
    role_resource = _find_resource(root_state, 'module.store.aws_iam_role_policy.runner')
    bucket_value = bucket_resource.get('values', {}) if bucket_resource else {}
    encryption_values = encryption_resource.get('values', {}) if encryption_resource else {}
    try:
        state_kms_arn = encryption_values['rule'][0]['apply_server_side_encryption_by_default'][0]['kms_master_key_id']
    except (KeyError, IndexError, TypeError):
        state_kms_arn = None
    if bucket_value.get('bucket') != receipt['bucket'] or state_kms_arn != receipt['kms_key_arn']:
        raise ValueError('Applied store state differs from the reviewed plan; reconcile state before retrying')
    policy_name = role_resource.get('values', {}).get('name') if role_resource else None
    if not isinstance(policy_name, str) or not policy_name:
        raise ValueError('Managed role policy identity is unavailable; reconcile state before retrying')

    aws = ['aws', '--profile', receipt['profile'], '--region', receipt['region'], '--no-cli-pager']
    listing = json.loads(command(aws + ['s3api', 'list-buckets', '--output', 'json']))
    owner_id = listing.get('Owner', {}).get('ID')
    if (not isinstance(owner_id, str) or not owner_id or
            not any(row.get('Name') == receipt['bucket'] for row in listing.get('Buckets', []))):
        raise ValueError('Applied bucket is not listed under the reviewed account owner')
    acl = json.loads(command(aws + ['s3api', 'get-bucket-acl', '--bucket', receipt['bucket'], '--output', 'json']))
    if acl.get('Owner', {}).get('ID') != owner_id:
        raise ValueError('Applied bucket ownership differs from the reviewed account')
    location = json.loads(command(aws + ['s3api', 'get-bucket-location', '--bucket', receipt['bucket'], '--output', 'json']))
    bucket_region = location.get('LocationConstraint') or 'us-east-1'
    if bucket_region != receipt['region']:
        raise ValueError('Applied bucket region differs from the reviewed region')
    versioning = json.loads(command(aws + ['s3api', 'get-bucket-versioning', '--bucket', receipt['bucket'], '--output', 'json']))
    encryption = json.loads(command(aws + ['s3api', 'get-bucket-encryption', '--bucket', receipt['bucket'], '--output', 'json']))
    public_access = json.loads(command(aws + ['s3api', 'get-public-access-block', '--bucket', receipt['bucket'], '--output', 'json']))
    bucket_policy = json.loads(json.loads(command(aws + ['s3api', 'get-bucket-policy', '--bucket', receipt['bucket'], '--output', 'json']))['Policy'])
    block = public_access.get('PublicAccessBlockConfiguration', {})
    rules = encryption.get('ServerSideEncryptionConfiguration', {}).get('Rules', [])
    if (versioning.get('Status') != 'Enabled' or len(rules) != 1 or
            rules[0].get('ApplyServerSideEncryptionByDefault', {}).get('SSEAlgorithm') != 'aws:kms' or
            rules[0].get('ApplyServerSideEncryptionByDefault', {}).get('KMSMasterKeyID') != receipt['kms_key_arn'] or
            any(block.get(key) is not True for key in ('BlockPublicAcls', 'BlockPublicPolicy', 'IgnorePublicAcls', 'RestrictPublicBuckets')) or
            bucket_policy != expected_bucket_policy):
        raise ValueError('Applied bucket controls failed independent verification; reconcile state before retrying')

    role_names = json.loads(command(aws + ['iam', 'list-role-policies', '--role-name', role, '--output', 'json']))
    if policy_name not in role_names.get('PolicyNames', []):
        raise ValueError('Managed role policy is absent; reconcile state before retrying')
    role_policy_result = json.loads(command(aws + ['iam', 'get-role-policy', '--role-name', role,
                                                   '--policy-name', policy_name, '--output', 'json']))
    actual_role_policy = role_policy_result.get('PolicyDocument')
    if isinstance(actual_role_policy, str):
        actual_role_policy = json.loads(actual_role_policy)
    if actual_role_policy != expected_role_policy:
        raise ValueError('Applied role policy failed independent verification; reconcile state before retrying')
    return {'bucket': receipt['bucket'], 'kms_key_arn': receipt['kms_key_arn'],
            'role_name': role, 'role_policy_name': policy_name, 'verified': True}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(execute(args.receipt), sort_keys=True))
    except Exception:
        print('Store apply or verification failed; inspect state before retrying.', file=sys.stderr)
        sys.exit(1)

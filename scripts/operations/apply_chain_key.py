#!/usr/bin/env python3
"""Apply one previously reviewed protected-key saved plan and verify the key.

Receipt must be the exact output of the plan wrapper. Keep receipt, plan and local state private. Never run concurrently
with another writer to that state.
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
import review_chain_store_plan as review


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def state_identity(path):
    if path.is_symlink():
        raise ValueError('State is a symlink')
    if not path.exists():
        return {'path': str(path), 'sha256': None, 'lineage': None, 'serial': None}
    if not path.is_file():
        raise ValueError('State is not a regular file')
    raw = path.read_bytes()
    state = json.loads(raw)
    if not isinstance(state.get('lineage'), str) or not state['lineage'] or type(state.get('serial')) is not int or state['serial'] < 0:
        raise ValueError('Invalid state identity')
    return {'path': str(path), 'sha256': hashlib.sha256(raw).hexdigest(), 'lineage': state['lineage'], 'serial': state['serial']}


def execute(receipt_path, run=subprocess.run):
    receipt_path = Path(receipt_path).resolve(strict=True)
    receipt_bytes = receipt_path.read_bytes()
    receipt = json.loads(receipt_bytes)
    required = {'phase', 'account', 'caller_arn', 'state', 'plan_sha256', 'config_sha256', 'provider_lock_sha256',
                'source_sha256', 'kit_revision', 'environment', 'region', 'profile', 'config_path', 'plan_path'}
    if set(receipt) != required or receipt['phase'] != 'key':
        raise ValueError('Invalid key plan receipt')
    state = Path(receipt['state']['path'])
    plan = Path(receipt['plan_path'])
    config = Path(receipt['config_path'])
    if any(not p.is_absolute() or p.is_symlink() for p in (state, plan, config)):
        raise ValueError('Canonical paths required')
    root = ROOT / 'terraform/chain-protected-key'
    dirs = (root, ROOT / 'terraform/modules/chain-protected-key', ROOT / 'terraform/modules/kit-environments')
    sources = {'terraform/chain-protected-key/main.tf', 'terraform/modules/chain-protected-key/main.tf',
               'scripts/operations/plan_chain_store.py', 'scripts/operations/apply_chain_key.py',
               'scripts/operations/review_chain_store_plan.py',
               'scripts/implementation/kit_environments.py', 'terraform/modules/kit-environments/main.tf'}
    if set(receipt['source_sha256']) != sources:
        raise ValueError('Incorrect source binding')
    env = {k: v for k, v in os.environ.items() if not (k.startswith('TF_VAR_') or k.startswith('TF_CLI_ARGS') or
           k in ('TF_WORKSPACE', 'TF_DATA_DIR', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_PROFILE', 'AWS_DEFAULT_PROFILE'))}
    env.update(AWS_PROFILE=receipt['profile'], AWS_DEFAULT_PROFILE=receipt['profile'], TF_IN_AUTOMATION='1')
    def command(argv, **kw):
        return run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=300, **kw).stdout
    def verify():
        if receipt_path.read_bytes() != receipt_bytes:
            raise ValueError('Receipt changed')
        if command(['git', '-C', str(ROOT), 'rev-parse', 'HEAD']).decode().strip() != receipt['kit_revision']:
            raise ValueError('Revision changed')
        if command(['git', '-C', str(ROOT), 'status', '--porcelain', '--untracked-files=all']).strip():
            raise ValueError('Working tree is not clean')
        for directory in dirs:
            found = {p.name for p in directory.iterdir() if p.name.endswith(('.tf', '.tf.json', '.auto.tfvars', '.auto.tfvars.json')) or p.name in ('terraform.tfvars', 'terraform.tfvars.json')}
            if directory.is_symlink() or found != {'main.tf'} or (directory / 'main.tf').is_symlink():
                raise ValueError('Unexpected Terraform source')
        if any(digest(ROOT / path) != expected for path, expected in receipt['source_sha256'].items()):
            raise ValueError('Source changed')
        if digest(root / '.terraform.lock.hcl') != receipt['provider_lock_sha256'] or digest(config) != receipt['config_sha256'] or digest(plan) != receipt['plan_sha256']:
            raise ValueError('Bound input changed')
        if state_identity(state) != receipt['state']:
            raise ValueError('State changed')
        identity = json.loads(command(['aws', '--profile', receipt['profile'], '--region', receipt['region'], '--no-cli-pager', 'sts', 'get-caller-identity', '--output', 'json']))
        if identity.get('Account') != receipt['account'] or identity.get('Arn') != receipt['caller_arn']:
            raise ValueError('Caller differs')
    with tempfile.TemporaryDirectory() as tmp:
        env['TF_DATA_DIR'] = str(Path(tmp) / 'terraform-data')
        verify()
        command(['terraform', '-chdir=' + str(root), 'init', '-backend-config=path=' + str(state), '-input=false', '-lockfile=readonly'])
        document = json.loads(command(['terraform', '-chdir=' + str(root), 'show', '-json', str(plan)]))
        review.validate_key_plan(document, module_address='module.key', environment=receipt['environment'], account=receipt['account'])
        verify()
        command(['terraform', '-chdir=' + str(root), 'apply', '-input=false', '-no-color', str(plan)])
        outputs = json.loads(command(['terraform', '-chdir=' + str(root), 'output', '-json']))
    arn = outputs['kms_key_arn']['value']
    if not isinstance(arn, str) or not arn.startswith('arn:aws:kms:' + receipt['region'] + ':' + receipt['account'] + ':key/'):
        raise ValueError('Unexpected resulting key ARN')
    base = ['aws', '--profile', receipt['profile'], '--region', receipt['region'], '--no-cli-pager', 'kms']
    meta = json.loads(command(base + ['describe-key', '--key-id', arn, '--output', 'json']))['KeyMetadata']
    policy = json.loads(json.loads(command(base + ['get-key-policy', '--key-id', arn, '--policy-name', 'default', '--output', 'json']))['Policy'])
    rotation = json.loads(command(base + ['get-key-rotation-status', '--key-id', arn, '--output', 'json']))
    expected_policy = {'Version': '2012-10-17', 'Statement': [{'Sid': 'EnableAccountAdministration', 'Effect': 'Allow', 'Principal': {'AWS': 'arn:aws:iam::' + receipt['account'] + ':root'}, 'Action': 'kms:*', 'Resource': '*'}]}
    if (meta.get('Arn') != arn or meta.get('AWSAccountId') != receipt['account'] or meta.get('KeyState') != 'Enabled' or
            meta.get('KeyManager') != 'CUSTOMER' or meta.get('KeyUsage') != 'ENCRYPT_DECRYPT' or
            meta.get('KeySpec') != 'SYMMETRIC_DEFAULT' or meta.get('MultiRegion') is not False or
            meta.get('Description') != 'Protected chain store for ' + receipt['environment'] or
            rotation.get('KeyRotationEnabled') is not True or policy != expected_policy):
        raise ValueError('Applied key failed independent verification; reconcile state before retry')
    return arn


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', required=True)
    args = parser.parse_args()
    try:
        print(execute(args.receipt))
    except Exception:
        print('Key apply or verification failed; inspect state before retrying.', file=sys.stderr)
        sys.exit(1)

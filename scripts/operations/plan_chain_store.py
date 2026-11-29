#!/usr/bin/env python3
"""Create and validate a local saved plan for the isolated protected-store roots.

This command never applies. Local state and saved plans must be kept private and
checkpointed by the operator. Local state must not be copied or concurrently modified outside Terraform.
This is not an effective-permissions audit.
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/implementation'))
import kit_environments as ke
import review_chain_store_plan as review


def execute(args, run=subprocess.run):
    config_path = Path(args.config).resolve(strict=True)
    initial_config_hash = hashlib.sha256(config_path.read_bytes()).hexdigest()
    config = ke.load(config_path)
    if (ke.check(config) or args.environment not in config['environments'] or
            args.account != config['aws']['account_id'] or args.region != config['aws']['region'] or
            args.profile != config['aws']['profile']):
        raise ValueError('Registered scope mismatch')
    if Path(args.state).is_symlink():
        raise ValueError('State must not be a symbolic link')
    state = Path(args.state).resolve()
    plan = Path(args.plan).absolute()
    if state == plan or state.is_symlink() or plan.exists() or plan.is_symlink():
        raise ValueError('Invalid state or plan path')
    if args.new_state == state.exists():
        raise ValueError('State existence does not match the selected mode')
    if args.phase == 'store' and not all((args.bucket, args.kms_key_arn, args.bucket_policy, args.role_policy)):
        raise ValueError('Store plan requires key, bucket and reviewed policy documents')
    values = {'config_path': str(config_path), 'account_id': args.account, 'region': args.region,
              'aws_profile': args.profile, 'environment_id': args.environment}
    if args.phase == 'store':
        values.update(bucket_name=args.bucket, kms_key_arn=args.kms_key_arn)
        bucket_policy_path, role_policy_path = Path(args.bucket_policy).resolve(strict=True), Path(args.role_policy).resolve(strict=True)
        bucket_policy = json.loads(bucket_policy_path.read_text())
        role_policy = json.loads(role_policy_path.read_text())
    else:
        bucket_policy_path = role_policy_path = None
    root = ROOT / 'terraform' / ('chain-protected-' + args.phase)
    module = ROOT / 'terraform/modules' / ('chain-protected-' + args.phase)
    kit_module = ROOT / 'terraform/modules/kit-environments'
    def check_sources():
        for directory in (root, module, kit_module):
            found = {p.name for p in directory.iterdir()
                     if p.name.endswith(('.tf', '.tf.json', '.auto.tfvars', '.auto.tfvars.json'))
                     or p.name in ('terraform.tfvars', 'terraform.tfvars.json')}
            if directory.is_symlink() or found != {'main.tf'} or (directory / 'main.tf').is_symlink():
                raise ValueError('Unexpected Terraform source or automatic variables')
    check_sources()
    def state_identity():
        if not state.exists():
            if not args.new_state:
                raise ValueError('State missing')
            return {'path': str(state), 'sha256': None, 'lineage': None, 'serial': None}
        if args.new_state or not state.is_file():
            raise ValueError('Unexpected state')
        raw = state.read_bytes()
        data = json.loads(raw)
        if (not isinstance(data.get('lineage'), str) or not data['lineage'] or
                type(data.get('serial')) is not int or data['serial'] < 0):
            raise ValueError('Invalid state identity')
        return {'path': str(state), 'sha256': hashlib.sha256(raw).hexdigest(),
                'lineage': data['lineage'], 'serial': data['serial']}
    state_binding = state_identity()
    env = {key: value for key, value in os.environ.items()
           if not (key.startswith('TF_VAR_') or key.startswith('TF_CLI_ARGS') or
                   key in ('TF_WORKSPACE', 'TF_DATA_DIR', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY',
                           'AWS_SESSION_TOKEN', 'AWS_PROFILE', 'AWS_DEFAULT_PROFILE'))}
    env['AWS_PROFILE'] = args.profile
    env['AWS_DEFAULT_PROFILE'] = args.profile
    env['TF_IN_AUTOMATION'] = '1'
    def command(argv, **kwargs):
        result = run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                     check=True, timeout=300, **kwargs)
        return result.stdout
    def git_revision():
        revision = command(['git', '--no-optional-locks', '-C', str(ROOT), 'rev-parse', '--verify', 'HEAD']).decode('ascii').strip()
        if not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', revision):
            raise ValueError('Invalid Git revision')
        status = command(['git', '--no-optional-locks', '-C', str(ROOT), 'status', '--porcelain=v1', '--untracked-files=all'])
        if status:
            raise ValueError('Kit checkout is not clean')
        return revision
    revision = git_revision()
    identity = json.loads(command(['aws', '--profile', args.profile, '--region', args.region,
                                   '--no-cli-pager', 'sts', 'get-caller-identity', '--output', 'json']))
    if (identity.get('Account') != args.account or not isinstance(args.caller_arn, str) or
            not args.caller_arn or identity.get('Arn') != args.caller_arn):
        raise ValueError('AWS caller mismatch')
    def digest(path):
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    applier = ROOT / 'scripts/operations' / ('apply_chain_key.py' if args.phase == 'key' else 'apply_chain_store.py')
    source_files = [root / 'main.tf', ROOT / 'terraform/modules' / ('chain-protected-' + args.phase) / 'main.tf',
                    Path(__file__), applier,
                    ROOT / 'scripts/operations/review_chain_store_plan.py',
                    ROOT / 'scripts/implementation/kit_environments.py',
                    ROOT / 'terraform/modules/kit-environments/main.tf']
    inputs = [config_path, root / '.terraform.lock.hcl', *source_files]
    if args.phase == 'store':
        inputs.extend((bucket_policy_path, role_policy_path))
    input_hashes = {path: digest(path) for path in inputs}
    if input_hashes[config_path] != initial_config_hash:
        raise ValueError('Config changed during validation')
    fd = os.open(plan, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            env['TF_DATA_DIR'] = str(Path(tmp) / 'terraform-data')
            varfile = Path(tmp) / 'scope.tfvars.json'
            varfile.write_text(json.dumps(values))
            if git_revision() != revision:
                raise ValueError('Kit revision changed')
            command(['terraform', '-chdir=' + str(root), 'init', '-backend-config=path=' + str(state), '-input=false', '-lockfile=readonly'])
            check_sources()
            if git_revision() != revision:
                raise ValueError('Kit revision changed')
            if any(digest(path) != expected for path, expected in input_hashes.items()):
                raise ValueError('Plan inputs changed')
            command(['terraform', '-chdir=' + str(root), 'plan', '-input=false',
                     '-state=' + str(state), '-out=' + str(plan), '-var-file=' + str(varfile)])
            os.chmod(plan, 0o600)
            document = json.loads(command(['terraform', '-chdir=' + str(root), 'show', '-json', str(plan)]))
            if args.phase == 'key':
                review.validate_key_plan(document, module_address='module.key', environment=args.environment, account=args.account)
            else:
                review.validate(document, module_address='module.store', bucket=args.bucket,
                                role=ke.identifiers(args.environment, config)['role_name'], account=args.account,
                                environment=args.environment, state_bucket=config['aws']['state_bucket'],
                                shared_base=config['shared_base']['id'], reviewed_bucket_policy=bucket_policy,
                                reviewed_role_policy=role_policy, kms_key_arn=args.kms_key_arn)
            check_sources()
            if git_revision() != revision:
                raise ValueError('Kit revision changed')
            if state_identity() != state_binding:
                raise ValueError('State changed during plan')
            if any(digest(path) != expected for path, expected in input_hashes.items()):
                raise ValueError('Plan inputs changed')
    except BaseException:
        plan.unlink(missing_ok=True)
        raise
    binding = {'phase': args.phase, 'account': args.account, 'caller_arn': args.caller_arn,
            'environment': args.environment, 'region': args.region, 'profile': args.profile,
            'config_path': str(config_path), 'plan_path': str(plan),
            'kit_revision': revision,
            'state': state_binding,
            'plan_sha256': digest(plan), 'config_sha256': digest(config_path),
            'provider_lock_sha256': digest(root / '.terraform.lock.hcl'),
            'source_sha256': {str(path.relative_to(ROOT)): digest(path) for path in source_files}}
    if args.phase == 'store':
        canonical_digest = lambda value: hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        binding.update(bucket=args.bucket, kms_key_arn=args.kms_key_arn,
                       reviewed_bucket_policy_sha256=canonical_digest(bucket_policy),
                       reviewed_role_policy_sha256=canonical_digest(role_policy))
    return binding


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase', choices=('key', 'store'), required=True)
    for flag in ('config', 'environment', 'account', 'region', 'profile', 'caller-arn', 'state', 'plan'):
        parser.add_argument('--' + flag, required=True)
    parser.add_argument('--new-state', action='store_true')
    for flag in ('bucket', 'kms-key-arn', 'bucket-policy', 'role-policy'):
        parser.add_argument('--' + flag)
    args = parser.parse_args()
    try:
        binding = execute(args)
    except Exception:
        print('Protected-store plan failed validation or could not be created.', file=sys.stderr)
        return 1
    print(json.dumps(binding, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

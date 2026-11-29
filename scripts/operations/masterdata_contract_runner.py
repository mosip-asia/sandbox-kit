"""Runner-side cache-first wrapper for source-derived masterdata contracts.

The supplied builder must be the reviewed local adapter/container invocation;
this module does not establish source provenance or runtime acceptance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

import masterdata_cache_binding as cache
from credential_redaction import mask


def _cache_state(prefix, expected_bucket_owner):
    if not isinstance(expected_bucket_owner, str) or not expected_bucket_owner.isdigit() or len(expected_bucket_owner) != 12:
        raise ValueError('Expected bucket owner is required')
    owner = ['--expected-bucket-owner', expected_bucket_owner]
    contract_key = cache._key(prefix, 'contract.json')
    marker_key = cache._key(prefix, 'binding.json')
    result = cache.subprocess.run(
        ['aws', 's3api', 'list-object-versions', '--bucket', cache._bucket(prefix),
         '--prefix', cache._key(prefix, '').rstrip('/'), *owner,
         '--output', 'json', '--no-cli-pager', '--no-paginate'],
        capture_output=True, check=False)
    if result.returncode:
        detail = result.stderr.decode('utf-8', 'replace') if isinstance(result.stderr, bytes) else str(result.stderr or '')
        try:
            code = json.loads(detail).get('Error', {}).get('Code')
        except (TypeError, ValueError, AttributeError):
            code = None
        if not isinstance(code, str):
            match = re.search(r'An error occurred \(([A-Za-z0-9]+)\) when calling the [A-Za-z0-9]+ operation', detail)
            code = match.group(1) if match else 'RequestFailed'
        if not re.fullmatch(r'[A-Za-z0-9]+', code):
            code = 'RequestFailed'
        raise ValueError('S3 masterdata cache lookup failed (' + code + ')')
    try:
        listing = json.loads(result.stdout)
    except (TypeError, ValueError):
        raise ValueError('S3 masterdata cache lookup failed') from None
    versions = listing.get('Versions', [])
    delete_markers = listing.get('DeleteMarkers', [])
    if not isinstance(versions, list) or not isinstance(delete_markers, list):
        raise ValueError('S3 masterdata cache history is malformed')
    # Keep the raw S3 response so IsTruncated stays present, including for an
    # empty listing. The AWS CLI paginator drops this field from its aggregate.
    if listing.get('IsTruncated') is not False:
        raise ValueError('S3 masterdata cache history is ambiguous')
    state = {contract_key: [], marker_key: []}
    for kind, values in (('Versions', versions), ('DeleteMarkers', delete_markers)):
        for row in values:
            if not isinstance(row, dict) or not isinstance(row.get('Key'), str):
                raise ValueError('S3 masterdata cache history is malformed')
            key = row['Key']
            if key in state:
                state[key].append((kind, row))
    if not state[contract_key] and not state[marker_key]:
        return False
    if any(len(state[key]) != 1 or state[key][0][0] != 'Versions' or
           state[key][0][1].get('IsLatest') is not True or
           not isinstance(state[key][0][1].get('VersionId'), str) or
           state[key][0][1]['VersionId'] in ('', 'null')
           for key in state):
        raise ValueError('S3 masterdata cache history is ambiguous')
    return True


def contract_for_runner(*, kit, lock_path, staged_source, postgres_source,
                        cache_prefix, build_contract, expected_bucket_owner, kms_key_arn,
                        on_result=None):
    """Return a verified cached or newly built contract.

    ``build_contract(source, lock, output)`` must run the pinned local fixture
    adapter and immutable reader image, writing ``output/masterdata-contract.json``.
    Its result is validated against lock, staged source and tool bytes before
    publication. No values or subprocess diagnostics are printed or returned.
    """
    lock_path = Path(lock_path)
    try:
        cache._storage_args(expected_bucket_owner, kms_key_arn)
        binding = cache.binding(kit, lock_path.read_bytes(), staged_source, postgres_source)
        prefix = cache.s3_prefix(cache_prefix, binding)
    except Exception as error:
        raise ValueError('Masterdata cache failed during input_binding (' + _short_error(error) + ')') from None
    try:
        hit = _cache_state(prefix, expected_bucket_owner)
    except Exception as error:
        code = re.fullmatch(r'S3 masterdata cache lookup failed \(([A-Za-z0-9]+)\)', str(error))
        if code:
            raise ValueError('Masterdata cache failed during history_lookup (AWS code ' + code.group(1) + ')') from None
        safe_errors = {
            'S3 masterdata cache lookup failed': 'history_response_invalid',
            'S3 masterdata cache history is ambiguous': 'history_ambiguous',
            'S3 masterdata cache history is malformed': 'history_malformed',
        }
        stage = safe_errors.get(str(error), 'history_lookup')
        raise ValueError('Masterdata cache failed during ' + stage) from None
    if hit:
        try:
            contract = cache.read_s3(cache_prefix, binding,
                                     expected_bucket_owner=expected_bucket_owner,
                                     kms_key_arn=kms_key_arn)
            if on_result:
                on_result({'status': 'cache_hit', 'cache_key': cache.cache_key(binding),
                           'contract_sha256': cache._digest(contract)})
            return contract
        except Exception:
            raise ValueError('Masterdata cache failed during cache_read') from None

    with tempfile.TemporaryDirectory(prefix='masterdata-contract-') as temporary:
        os.chmod(temporary, 0o700)
        output = Path(temporary) / 'output'
        try:
            step = 'contract_build'
            output.mkdir(mode=0o700)
            build_contract(Path(staged_source), lock_path, output)
            contract = (output / 'masterdata-contract.json').read_bytes()
            step = 'contract_validation'
            cache.make_record(binding, contract)
            step = 'cache_publish'
            cache.publish_s3(cache_prefix, binding, contract,
                             expected_bucket_owner=expected_bucket_owner,
                             kms_key_arn=kms_key_arn)
            step = 'cache_readback'
            retained = cache.read_s3(cache_prefix, binding,
                                     expected_bucket_owner=expected_bucket_owner,
                                     kms_key_arn=kms_key_arn)
            if retained != contract:
                raise ValueError('Published cache bytes differ')
            if on_result:
                on_result({'status': 'built_and_published', 'cache_key': cache.cache_key(binding),
                           'contract_sha256': cache._digest(retained)})
            return retained
        except Exception:
            raise ValueError('Masterdata cache failed during ' + step) from None


ROOT = Path(__file__).resolve().parents[2]
POSTGRES_URL = 'https://ftp.postgresql.org/pub/source/v15.19/postgresql-15.19.tar.bz2'
POSTGRES_SHA256 = 'e1a64a87a46b825b88c082e4518161a47aab53c45694964f8ba1df28f7859f89'
IMAGE = 'mosipid/masterdata-loader@sha256:72fa7caff319d45d379b50b1fe535be32d0c0df282a8ea38c385ee7d93ddc559'


def _short_error(error):
    """Keep a useful bounded error type and message for protected diagnostics."""
    live_values = [os.environ.get(name, '') for name in
                   ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN',
                    'KIT_WIREGUARD_CONFIG', 'GITHUB_TOKEN')]
    detail = mask(str(error), live_values)
    detail = ''.join(char if char.isprintable() else ' ' for char in detail)
    detail = ' '.join(detail.split())
    return type(error).__name__ + ': ' + detail[:160]


def _aws_json(region, *args):
    result = subprocess.run(['aws', '--no-cli-pager', '--region', region, *args, '--output', 'json'],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=300)
    return json.loads(result.stdout)


class _CliClient:
    def __init__(self, service, region):
        self.service, self.region = service, region

    def __getattr__(self, operation):
        def call(**parameters):
            name = re.sub(r'([a-z0-9])([A-Z])', r'\1-\2', operation).lower().replace('_', '-')
            args = [self.service, name]
            for key, value in parameters.items():
                flag = re.sub(r'([a-z0-9])([A-Z])', r'\1-\2', key).lower().replace('_', '-')
                args.extend(('--' + flag, str(value)))
            return _aws_json(self.region, *args)
        return call


def _protected_store(environment, actions, config_path=None):
    sys.path.insert(0, str(ROOT / 'scripts/implementation'))
    sys.path.insert(0, str(ROOT / 'scripts/operations'))
    import kit_environments as ke
    import protected_store_verifier
    config = ke.load(config_path)
    scope = ke.operation_scope(environment, config)
    if (actions.get('repository') != config['github']['repository'] or
            actions.get('ref') != 'refs/heads/' + config['github']['branch']):
        raise ValueError('GitHub repository or ref differs from registered configuration')
    bucket = ke.chain_store_bucket_name(environment, config)
    s3, iam, kms, sts = (_CliClient(name, scope['region']) for name in ('s3api', 'iam', 'kms', 'sts'))
    caller = sts.get_caller_identity()
    if caller.get('Account') != scope['account']:
        raise ValueError('AWS account differs from registered configuration')
    if not protected_store_verifier.verify(
            s3, iam, kms, sts, bucket=bucket, account=scope['account'],
            role=ke.identifiers(environment, config)['role_name'], environment=environment,
            state_bucket=config['aws']['state_bucket'], shared_base=config['shared_base']['id'],
            region=scope['region']):
        raise ValueError('Protected store verification failed')
    encryption = s3.get_bucket_encryption(Bucket=bucket, ExpectedBucketOwner=scope['account'])
    rules = encryption.get('ServerSideEncryptionConfiguration', {}).get('Rules', [])
    if len(rules) != 1:
        raise ValueError('Protected store encryption metadata is unavailable')
    kms_arn = rules[0].get('ApplyServerSideEncryptionByDefault', {}).get('KMSMasterKeyID')
    if not protected_store_verifier.verify(
            s3, iam, kms, sts, bucket=bucket, account=scope['account'],
            role=ke.identifiers(environment, config)['role_name'], environment=environment,
            state_bucket=config['aws']['state_bucket'], shared_base=config['shared_base']['id'],
            region=scope['region'], kms_key_arn=kms_arn):
        raise ValueError('Protected store metadata changed during verification')
    return scope, bucket, kms_arn


def _build_with_locked_adapter(source, lock, output, *, packages):
    work = output.parent / 'adapter-work'
    work.mkdir(mode=0o700)
    command = [
        'docker', 'run', '--rm', '--platform', 'linux/amd64', '--network', 'none', '--read-only',
        '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pids-limit', '256',
        '--memory', '3g', '--cpus', '2', '--user', str(os.getuid()) + ':' + str(os.getgid()),
        '--tmpfs', '/tmp:rw,nosuid,size=128m',
        '--mount', 'type=bind,src=' + str(ROOT) + ',dst=/kit,readonly',
        '--mount', 'type=bind,src=' + str(source) + ',dst=/source,readonly',
        '--mount', 'type=bind,src=' + str(packages) + ',dst=/packages,readonly',
        '--mount', 'type=bind,src=' + str(work) + ',dst=/work',
        '--env', 'PYTHONDONTWRITEBYTECODE=1', '--env', 'OPENBLAS_NUM_THREADS=1',
        '--entrypoint', 'python3', IMAGE,
        '/kit/scripts/implementation/check_reference_data_adapter_local.py',
        '--postgres-source', '/packages/postgresql-15.19.tar.bz2', '--source', '/source',
        '--lock', '/kit/upstream-lock.json', '--output', '/work/rehearsal', '--execute-local-rehearsal']
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1800)
    produced = work / 'rehearsal' / 'consumer' / 'masterdata-contract.json'
    if not produced.is_file() or produced.is_symlink():
        raise ValueError('Adapter did not produce a masterdata contract')
    shutil.copyfile(produced, output / 'masterdata-contract.json')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    import credential_redaction
    credential_redaction.configure_or_protected()
    if os.environ.get('GITHUB_ACTIONS') != 'true':
        parser.error('This command requires a GitHub Actions runner')
    actions = {'repository': os.environ.get('GITHUB_REPOSITORY'), 'ref': os.environ.get('GITHUB_REF')}
    phase = 'protected_store_check'
    try:
        scope, bucket, kms_arn = _protected_store(args.environment, actions)
        base = Path(os.environ.get('RUNNER_TEMP', tempfile.gettempdir()))
        with tempfile.TemporaryDirectory(prefix='masterdata-cache-', dir=base) as temporary:
            root = Path(temporary); os.chmod(root, 0o700)
            source, packages = root / 'source', root / 'packages'
            git_cache = root / 'git-cache'
            packages.mkdir(mode=0o700)
            sys.path.insert(0, str(ROOT / 'scripts/implementation'))
            from prepare_reference_masterdata_sources import prepare
            lock_path = ROOT / 'upstream-lock.json'
            phase = 'locked_source_staging'
            prepare(lock_path, git_cache.absolute(), source, acquire=True)
            phase = 'postgres_archive_download'
            archive = packages / 'postgresql-15.19.tar.bz2'
            request = urllib.request.Request(POSTGRES_URL, headers={'User-Agent': 'sandbox-kit-masterdata-cache'})
            with urllib.request.urlopen(request, timeout=900) as response, archive.open('wb') as destination:
                shutil.copyfileobj(response, destination)
            if hashlib.sha256(archive.read_bytes()).hexdigest() != POSTGRES_SHA256:
                raise ValueError('Pinned PostgreSQL archive digest mismatch')
            def build(source_path, lock_path, output):
                subprocess.run(['docker', 'pull', '--platform', 'linux/amd64', IMAGE],
                               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3600)
                _build_with_locked_adapter(source_path, lock_path, output, packages=packages)
            cache_prefix = 's3://' + bucket + '/environments/' + args.environment + '/cache'
            result = {}
            phase = 'contract_cache_lookup_or_build'
            contract = contract_for_runner(
                kit=ROOT, lock_path=lock_path, staged_source=source, postgres_source=archive,
                cache_prefix=cache_prefix, expected_bucket_owner=scope['account'], kms_key_arn=kms_arn,
                build_contract=build, on_result=result.update)
            result['runtime_accepted'] = False
            print(json.dumps(result, sort_keys=True))
            output_path = os.environ.get('GITHUB_OUTPUT')
            if output_path:
                with open(output_path, 'a', encoding='utf-8') as output:
                    for name in ('status', 'cache_key', 'contract_sha256'):
                        value = result.get(name)
                        if not isinstance(value, str) or not re.fullmatch(r'[a-z0-9_]{1,32}' if name == 'status' else r'[0-9a-f]{64}', value):
                            raise ValueError('Invalid masterdata result metadata')
                        output.write(name + '=' + value + '\n')
    except Exception as error:
        message = str(error)
        if not message.startswith('Masterdata cache failed during '):
            message = 'Masterdata cache preparation failed closed at ' + phase + ' (' + _short_error(error) + ')'
        parser.error(message)


if __name__ == '__main__':
    main()

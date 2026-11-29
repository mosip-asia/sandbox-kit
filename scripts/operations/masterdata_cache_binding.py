"""Bind source-derived master-data contracts and cache only those contracts in S3.

The caller must independently authenticate the lock, staged source provenance,
and container image. Hash consistency does not prove provenance or replace the
downstream master-data contract collector and its existing gates. Deployment
seed data and runtime handoff artifacts are outside this cache.
"""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from prepare_reference_masterdata_sources import IMAGE, WRITER_SHA, ORDER_SHA, seed_operations
from check_reference_data_adapter_local import POSTGRES_SHA
from reference_masterdata import PARSERS, canonical

TOOLS = (
    'scripts/implementation/prepare_reference_masterdata_sources.py',
    'scripts/implementation/build_reference_schema_contracts.py',
    'scripts/implementation/build_reference_constraints.py',
    'scripts/implementation/build_reference_masterdata_contract.py',
    'scripts/implementation/check_reference_data_adapter_local.py',
    'scripts/operations/reference_masterdata.py',
    'scripts/operations/reference_postgres.py',
    'scripts/operations/reference_runtime.py',
    'scripts/operations/reference_initialization.py',
    'scripts/implementation/kit_environments.py',
    'scripts/implementation/profile_selection.py',
    'scripts/implementation/profile_sizes.py',
)
SHA = re.compile(r'[0-9a-f]{64}\Z')
ACCOUNT = re.compile(r'[0-9]{12}\Z')
KMS_ARN = re.compile(r'arn:aws:kms:([a-z0-9-]+):([0-9]{12}):key/([A-Za-z0-9-]+)\Z')


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _read(root, name):
    path = PurePosixPath(name)
    if path.is_absolute() or not path.parts or any(part in ('..', '.') for part in path.parts):
        raise ValueError('Invalid input path')
    current = Path(root)
    if current.is_symlink():
        raise ValueError('Symlinked inputs are not accepted')
    for part in path.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError('Symlinked inputs are not accepted')
    return current.read_bytes()


def _inventory(source, prefix, entries, pattern, expected_count):
    if not isinstance(entries, dict) or len(entries) != expected_count:
        raise ValueError('Incomplete source inventory')
    for name, digest in entries.items():
        if (not isinstance(name, str) or not re.fullmatch(pattern, name) or
                not isinstance(digest, str) or not SHA.fullmatch(digest) or
                _digest(_read(source, prefix + '/' + name)) != digest):
            raise ValueError('Source bytes differ from inventory')


def binding(kit, lock_bytes, source, postgres_source):
    """Derive a binding from independently verified staged inputs and tool bytes.

    The staged source must be produced by the reviewed source preparer from
    independently verified Git objects. The caller separately verifies its image
    actually ran by digest. Tool source and local PostgreSQL archive are hashed.
    """
    lock = json.loads(lock_bytes)
    record_raw = _read(source, 'source.json')
    record = json.loads(record_raw)
    schema_raw = _read(source, 'schema.json')
    schema = json.loads(schema_raw)
    lock_sha = _digest(lock_bytes)
    if (schema.get('lock_sha256') != lock_sha or record['schema_packet_sha256'] != _digest(schema_raw) or
            record['consumer_digest'] != IMAGE or record['writer_sha256'] != WRITER_SHA or
            record['table_order_sha256'] != ORDER_SHA):
        raise ValueError('Source or schema binding changed')
    for purpose, field in [('masterdata-loader', 'data_source'), ('schema:mosip_master', 'schema_source')]:
        rows = [r for r in lock['resolved_config_data_sources'] if r.get('purpose') == purpose and r.get('status') == 'resolved']
        if len(rows) != 1 or record[field] != {k: rows[0][k] for k in ('commit', 'repository')}:
            raise ValueError('Source commit binding changed')
    images = [r for r in lock['reference_image_manifests'] if r.get('repository') == 'mosipid/masterdata-loader']
    if len(images) != 1 or images[0].get('linux_amd64_digest') != IMAGE:
        raise ValueError('Consumer image binding changed')
    _inventory(source, 'xlsx', record['files_sha256'], r'[a-z_]+\.xlsx', 37)
    entries = list((Path(source) / 'xlsx').iterdir())
    if any(not item.is_file() or item.is_symlink() for item in entries) or {item.name for item in entries} != set(record['files_sha256']):
        raise ValueError('Workbook inventory contains unexpected entries')
    _inventory(source, 'ddl', record['seed_files_sha256'], r'db_scripts/mosip_master/(?:dml\.sql|dml/[a-z_-]+\.csv)', 16)
    if 'db_scripts/mosip_master/dml.sql' not in record['seed_files_sha256']:
        raise ValueError('Missing seed SQL')
    seed_sql = _read(source, 'ddl/db_scripts/mosip_master/dml.sql')
    if set(record['seed_files_sha256']) != {'db_scripts/mosip_master/dml.sql', *(row['path'] for row in seed_operations(seed_sql))}:
        raise ValueError('Seed inventory does not match SQL include closure')
    schema_contract = schema['contracts']['mosip_master']
    if (schema_contract.get('version') != record['schema_source']['commit'] or
            schema_contract.get('repository') != record['schema_source']['repository']):
        raise ValueError('Schema source identity changed')
    ddl = schema_contract['source_files_sha256']
    if not isinstance(ddl, dict) or not ddl:
        raise ValueError('Missing schema source inventory')
    _inventory(source, 'ddl', ddl, r'[A-Za-z0-9_./-]+', len(ddl))
    tools = {}
    for name in TOOLS:
        digest = _digest(_read(kit, name))
        tools[name] = digest
    if Path(postgres_source).is_symlink() or _digest(Path(postgres_source).read_bytes()) != POSTGRES_SHA:
        raise ValueError('PostgreSQL source archive differs from pin')
    value = {'schema_version': 1, 'lock_sha256': lock_sha, 'source_record_sha256': _digest(record_raw),
             'schema_sha256': _digest(schema_raw), 'workbook_sha256': record['files_sha256'],
             'seed_sha256': record['seed_files_sha256'], 'ddl_sha256': ddl, 'image_digest': IMAGE,
             'data_source': record['data_source'], 'schema_source': record['schema_source'],
             'writer_sha256': WRITER_SHA, 'table_order_sha256': ORDER_SHA, 'postgres_source_sha256': POSTGRES_SHA,
             'parser_versions': PARSERS, 'tool_sha256': tools,
             'binding_tool_sha256': _digest(Path(__file__).read_bytes())}
    return value


def cache_key(binding_value):
    return _digest(canonical(binding_value))


def make_record(binding_value, contract_bytes):
    """Bind a generated contract to the expected inputs after validating its self-hash."""
    value = json.loads(contract_bytes)
    if (not isinstance(value, dict) or value.get('schema_version') != 1 or value.get('runtime_accepted') is not False or
            value.get('parser_versions') != binding_value['parser_versions'] or
            value.get('version') != _digest(canonical({k: v for k, v in value.items() if k != 'version'}))):
        raise ValueError('Invalid masterdata contract')
    source = value.get('source')
    if not isinstance(source, dict) or any(source.get(field) != binding_value[target] for field, target in
            [('schema_packet_sha256', 'schema_sha256'), ('consumer_digest', 'image_digest'),
             ('writer_sha256', 'writer_sha256'), ('table_order_sha256', 'table_order_sha256'),
             ('files_sha256', 'workbook_sha256'), ('seed_files_sha256', 'seed_sha256'),
             ('data_source', 'data_source'), ('schema_source', 'schema_source')]):
        raise ValueError('Contract source does not match the cache binding')
    return {'schema_version': 1, 'cache_key': cache_key(binding_value), 'contract_sha256': _digest(contract_bytes)}


def verify(record, binding_value, contract_bytes):
    """Refuse absent, stale or malformed records. Does not establish authenticity."""
    if record != make_record(binding_value, contract_bytes):
        raise ValueError('Masterdata cache binding is missing or stale')


def s3_prefix(bucket_prefix, binding_value):
    """Return an immutable, input-complete S3 cache location.

    ``bucket_prefix`` is a bucket URI and optional prefix, for example
    ``s3://bucket/environments/demo/cache``. Deployment seed data and runtime
    handoff artifacts have their own lifecycle and are never placed here.
    """
    if not isinstance(bucket_prefix, str) or not bucket_prefix.startswith('s3://'):
        raise ValueError('An S3 bucket URI is required')
    base = bucket_prefix.rstrip('/')
    if any(part in ('.', '..') for part in base[5:].split('/')):
        raise ValueError('Invalid S3 cache prefix')
    return base + '/masterdata-contract/v1/' + cache_key(binding_value)


def _aws(args):
    result = subprocess.run(['aws', 's3api', *args, '--output', 'json', '--no-cli-pager'],
                            capture_output=True, check=False)
    return result


def _storage_args(expected_bucket_owner, kms_key_arn):
    match = KMS_ARN.fullmatch(kms_key_arn) if isinstance(kms_key_arn, str) else None
    if (not isinstance(expected_bucket_owner, str) or not ACCOUNT.fullmatch(expected_bucket_owner) or
            not match or match.group(2) != expected_bucket_owner):
        raise ValueError('Expected bucket owner and same-account KMS key ARN are required')
    return ['--expected-bucket-owner', expected_bucket_owner]


def _check_head(raw, expected_owner, kms_key_arn):
    try:
        head = json.loads(raw)
    except (TypeError, ValueError):
        raise ValueError('Invalid S3 object metadata') from None
    if (head.get('ServerSideEncryption') != 'aws:kms' or head.get('SSEKMSKeyId') != kms_key_arn or
            not isinstance(head.get('VersionId'), str) or not head['VersionId'] or head['VersionId'] == 'null'):
        raise ValueError('S3 object encryption or version metadata differs')
    return head


def _get_object(prefix, name, owner, expected_owner, kms_key_arn):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / name
        result = _aws(['get-object', '--bucket', _bucket(prefix), '--key', _key(prefix, name), str(path), *owner])
        if result.returncode:
            raise ValueError('S3 masterdata cache object is absent')
        head = _check_head(result.stdout, expected_owner, kms_key_arn)
        raw = path.read_bytes()
        if head.get('Metadata', {}).get('sha256') != _digest(raw):
            raise ValueError('S3 object digest differs')
        return raw


def publish_s3(bucket_prefix, binding_value, contract_bytes, *, expected_bucket_owner, kms_key_arn):
    """Publish a verified source-derived contract; publish its marker last.

    The cache key covers the lock, source data, images, PostgreSQL archive and
    every pinned generator/tool digest. A failed partial upload has no marker
    and therefore cannot be consumed as a cache hit.
    """
    record = make_record(binding_value, contract_bytes)
    owner = _storage_args(expected_bucket_owner, kms_key_arn)
    prefix = s3_prefix(bucket_prefix, binding_value)
    with tempfile.TemporaryDirectory() as directory:
        contract_path = Path(directory) / 'contract.json'
        record_path = Path(directory) / 'binding.json'
        contract_path.write_bytes(contract_bytes)
        record_path.write_bytes(canonical(record))
        for name, path, raw in (('contract.json', contract_path, contract_bytes),
                                ('binding.json', record_path, canonical(record))):
            result = _aws(['put-object', '--bucket', _bucket(prefix), '--key', _key(prefix, name),
                           '--body', str(path), '--if-none-match', '*', '--server-side-encryption', 'aws:kms',
                           '--ssekms-key-id', kms_key_arn, '--metadata', 'sha256=' + _digest(raw), *owner])
            if result.returncode:
                try:
                    if name == 'contract.json':
                        old_contract = _get_object(prefix, 'contract.json', owner, expected_bucket_owner, kms_key_arn)
                        if old_contract != contract_bytes:
                            raise ValueError('Immutable contract conflict')
                        # The marker remains last, and an existing marker must be a valid exact match.
                        try:
                            old_record = _get_object(prefix, 'binding.json', owner, expected_bucket_owner, kms_key_arn)
                        except ValueError:
                            old_record = None
                        if old_record is not None:
                            verify(json.loads(old_record), binding_value, old_contract)
                            if old_record != canonical(record):
                                raise ValueError('Immutable marker conflict')
                            return record
                        continue
                    old_contract = _get_object(prefix, 'contract.json', owner, expected_bucket_owner, kms_key_arn)
                    old_record = _get_object(prefix, 'binding.json', owner, expected_bucket_owner, kms_key_arn)
                    verify(json.loads(old_record), binding_value, old_contract)
                    if old_contract != contract_bytes or old_record != canonical(record):
                        raise ValueError('Immutable entry conflict')
                    return record
                except Exception:
                    raise ValueError('S3 masterdata cache publication conflict') from None
            try:
                put_response = json.loads(result.stdout)
            except (TypeError, ValueError):
                raise ValueError('S3 put response omitted version metadata') from None
            if (put_response.get('ServerSideEncryption') != 'aws:kms' or
                    put_response.get('SSEKMSKeyId') != kms_key_arn or
                    not isinstance(put_response.get('VersionId'), str) or
                    not put_response['VersionId'] or put_response['VersionId'] == 'null'):
                raise ValueError('S3 put response encryption or version metadata differs')
    return record


def read_s3(bucket_prefix, binding_value, *, expected_bucket_owner, kms_key_arn):
    """Read and validate a cache entry, failing closed on absent/stale bytes."""
    prefix = s3_prefix(bucket_prefix, binding_value)
    owner = _storage_args(expected_bucket_owner, kms_key_arn)
    with tempfile.TemporaryDirectory() as directory:
        contract_path = Path(directory) / 'contract.json'
        record_path = Path(directory) / 'binding.json'
        record = json.loads(_get_object(prefix, 'binding.json', owner, expected_bucket_owner, kms_key_arn))
        contract = _get_object(prefix, 'contract.json', owner, expected_bucket_owner, kms_key_arn)
        verify(record, binding_value, contract)
        return contract


def _bucket(prefix):
    return prefix[5:].split('/', 1)[0]


def _key(prefix, name):
    return prefix[5:].split('/', 1)[1] + '/' + name

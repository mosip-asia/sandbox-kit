"""Local cache bindings reject changed inputs and do not prove provenance."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
import masterdata_cache_binding as m
import masterdata_source_lock_check


def digest(value):
    return hashlib.sha256(value).hexdigest()


def put(root, name, value):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value)
    return digest(value)


class CacheBindingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.kit, self.source = root / 'kit', root / 'source'
        self.postgres = root / 'postgres.tar'
        self.postgres.write_bytes(b'fixture archive')
        self.archive_patch = patch.object(m, 'POSTGRES_SHA', digest(b'fixture archive'))
        self.archive_patch.start()
        self.addCleanup(self.archive_patch.stop)
        for name in m.TOOLS:
            put(self.kit, name, name.encode())
        self.data = {'commit': 'a' * 40, 'repository': 'https://github.com/mosip/data'}
        self.schema_source = {'commit': 'b' * 40, 'repository': 'https://github.com/mosip/schema'}
        lock = {'reference_execution_preparation': {},
                'resolved_config_data_sources': [dict(self.data, purpose='masterdata-loader', status='resolved'),
                    dict(self.schema_source, purpose='schema:mosip_master', status='resolved')],
                'reference_image_manifests': [{'repository': 'mosipid/masterdata-loader', 'linux_amd64_digest': m.IMAGE}]}
        self.lock = json.dumps(lock).encode()
        self.workbooks = {chr(97 + i // 26) + chr(97 + i % 26) + '.xlsx': b'workbook' + bytes([i]) for i in range(37)}
        workbook_hash = {n: put(self.source, 'xlsx/' + n, v) for n, v in self.workbooks.items()}
        seed_sql = '\\c mosip_master\n' + ''.join(
            "TRUNCATE TABLE master.seed_%s CASCADE; \\COPY master.seed_%s (id) FROM './dml/seed-%s.csv' delimiter ',' HEADER csv;\n" %
            (chr(97+i), chr(97+i), chr(97+i)) for i in range(15))
        seeds = {'db_scripts/mosip_master/dml.sql': seed_sql.encode()}
        seeds.update({'db_scripts/mosip_master/dml/seed-' + chr(97+i) + '.csv': bytes([i]) for i in range(15)})
        seed_hash = {n: put(self.source, 'ddl/' + n, v) for n, v in seeds.items()}
        ddl = {'db_scripts/mosip_master/ddl.sql': put(self.source, 'ddl/db_scripts/mosip_master/ddl.sql', b'ddl')}
        schema = {'lock_sha256': digest(self.lock), 'contracts': {'mosip_master': dict(self.schema_source, version=self.schema_source['commit'], source_files_sha256=ddl)}}
        schema_raw = json.dumps(schema).encode()
        put(self.source, 'schema.json', schema_raw)
        self.source_record = {'data_source': self.data, 'schema_source': self.schema_source,
                              'files_sha256': workbook_hash, 'seed_files_sha256': seed_hash,
                              'schema_packet_sha256': digest(schema_raw), 'consumer_digest': m.IMAGE,
                              'writer_sha256': m.WRITER_SHA, 'table_order_sha256': m.ORDER_SHA}
        put(self.source, 'source.json', json.dumps(self.source_record).encode())
        self.bound = m.binding(self.kit, self.lock, self.source, self.postgres)
        body = {'schema_version': 1, 'runtime_accepted': False, 'parser_versions': m.PARSERS,
                'source': self.source_record, 'baseline': {}, 'tables': {}}
        self.contract = json.dumps(dict(body, version=digest(m.canonical(body)))).encode()
        self.record = m.make_record(self.bound, self.contract)

    def test_valid_binding_and_cache_record(self):
        m.verify(self.record, self.bound, self.contract)
        self.assertEqual(len(m.cache_key(self.bound)), 64)

    def test_all_generator_tools_are_present(self):
        self.assertEqual(masterdata_source_lock_check.check(), len(m.TOOLS))

    def test_source_tool_check_fails_fast_when_tools_are_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            kit = Path(directory)
            source = kit / m.TOOLS[0]
            source.parent.mkdir(parents=True)
            source.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'missing or unreadable'):
                masterdata_source_lock_check.check(kit)

    def test_each_input_class_detects_changed_bytes(self):
        for root, path in [(self.source, 'xlsx/aa.xlsx'), (self.source, 'ddl/db_scripts/mosip_master/dml.sql'),
                           (self.source, 'ddl/db_scripts/mosip_master/ddl.sql'),
                           (self.postgres.parent, self.postgres.name)]:
            target = root / path
            original = target.read_bytes()
            target.write_bytes(b'changed')
            with self.subTest(path=path), self.assertRaises(ValueError):
                m.binding(self.kit, self.lock, self.source, self.postgres)
            target.write_bytes(original)
        with self.assertRaises(ValueError):
            m.binding(self.kit, self.lock + b' ', self.source, self.postgres)

    def test_changed_generator_changes_cache_key_without_manual_lock_update(self):
        for name in (m.TOOLS[0], 'scripts/implementation/build_reference_constraints.py',
                     'scripts/implementation/kit_environments.py', 'scripts/implementation/profile_selection.py',
                     'scripts/implementation/profile_sizes.py'):
            tool = self.kit / name
            original = tool.read_bytes()
            tool.write_bytes(b'updated generator')
            with self.subTest(name=name):
                updated = m.binding(self.kit, self.lock, self.source, self.postgres)
                self.assertNotEqual(m.cache_key(updated), m.cache_key(self.bound))
                with self.assertRaises(ValueError):
                    m.verify(self.record, updated, self.contract)
            tool.write_bytes(original)

    def test_stale_record_missing_binding_or_changed_contract_refused(self):
        for record in (None, {}, dict(self.record, cache_key='f' * 64), dict(self.record, contract_sha256='e' * 64)):
            with self.subTest(record=record), self.assertRaises(ValueError):
                m.verify(record, self.bound, self.contract)
        changed = copy.deepcopy(self.bound)
        changed['image_digest'] = 'sha256:' + 'd' * 64
        with self.assertRaises(ValueError):
            m.verify(self.record, changed, self.contract)
        with self.assertRaises(ValueError):
            m.verify(self.record, self.bound, self.contract + b' ')

    def test_symlinked_source_refused(self):
        path = self.source / 'xlsx/aa.xlsx'
        target = path.with_suffix('.copy')
        target.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(target)
        with self.assertRaises(ValueError):
            m.binding(self.kit, self.lock, self.source, self.postgres)

    def test_s3_cache_key_is_input_complete_and_scoped(self):
        prefix = m.s3_prefix('s3://bucket/env/cache/', self.bound)
        self.assertEqual(prefix, 's3://bucket/env/cache/masterdata-contract/v1/' + m.cache_key(self.bound))
        changed = copy.deepcopy(self.bound)
        changed['tool_sha256']['tool'] = 'a' * 64
        self.assertNotEqual(m.s3_prefix('s3://bucket/env/cache', changed), prefix)
        with self.assertRaises(ValueError):
            m.s3_prefix('../bucket/cache', self.bound)

    def test_s3_publish_writes_cache_marker_after_contract(self):
        calls = []
        def fake_run(argv, **kwargs):
            calls.append(argv)
            response = {'VersionId': 'v1', 'ServerSideEncryption': 'aws:kms',
                        'SSEKMSKeyId': 'arn:aws:kms:us-east-1:123456789012:key/abcd-1234'}
            return SimpleNamespace(returncode=0, stdout=json.dumps(response).encode(), stderr=b'')
        with patch.object(m.subprocess, 'run', side_effect=fake_run):
            record = m.publish_s3('s3://bucket/env/cache', self.bound, self.contract,
                                  expected_bucket_owner='123456789012',
                                  kms_key_arn='arn:aws:kms:us-east-1:123456789012:key/abcd-1234')
        self.assertEqual(record, self.record)
        self.assertTrue(calls[0][calls[0].index('--key') + 1].endswith('/contract.json'))
        self.assertTrue(calls[1][calls[1].index('--key') + 1].endswith('/binding.json'))
        self.assertIn('--expected-bucket-owner', calls[0])
        for call in calls:
            self.assertIn('--if-none-match', call)
            self.assertIn('--ssekms-key-id', call)
            self.assertIn('aws:kms', call)

    def test_s3_puts_only_immutable_masterdata_prefix(self):
        calls = []
        def fake_run(argv, **kwargs):
            calls.append(argv)
            return SimpleNamespace(returncode=0, stdout=json.dumps({
                'VersionId': 'v1', 'ServerSideEncryption': 'aws:kms',
                'SSEKMSKeyId': 'arn:aws:kms:us-east-1:123456789012:key/abcd-1234'}).encode(), stderr=b'')
        with patch.object(m.subprocess, 'run', side_effect=fake_run):
            m.publish_s3('s3://bucket/environments/testenv/cache', self.bound, self.contract,
                         expected_bucket_owner='123456789012',
                         kms_key_arn='arn:aws:kms:us-east-1:123456789012:key/abcd-1234')
        self.assertIn('environments/testenv/cache/masterdata-contract/v1/',
                      calls[0][calls[0].index('--key') + 1])
        self.assertIn('environments/testenv/cache/masterdata-contract/v1/',
                      calls[1][calls[1].index('--key') + 1])

    def test_s3_read_refuses_missing_and_stale_cache(self):
        def missing(*args, **kwargs):
            return SimpleNamespace(returncode=1, stdout=b'', stderr=b'NoSuchKey')
        opts = {'expected_bucket_owner': '123456789012',
                'kms_key_arn': 'arn:aws:kms:us-east-1:123456789012:key/abcd-1234'}
        with patch.object(m.subprocess, 'run', side_effect=missing), self.assertRaises(ValueError):
            m.read_s3('s3://bucket/env/cache', self.bound, **opts)

        def stale(argv, **kwargs):
            # Reproduce a valid key marker with a contract from another input set.
            destination = Path(argv[argv.index('--expected-bucket-owner') - 1])
            if argv[argv.index('--key') + 1].endswith('binding.json'):
                destination.write_bytes(json.dumps(dict(self.record, cache_key='f' * 64)).encode())
            else:
                destination.write_bytes(self.contract)
            return SimpleNamespace(returncode=0, stdout=b'', stderr=b'')
        with patch.object(m.subprocess, 'run', side_effect=stale), self.assertRaises(ValueError):
            m.read_s3('s3://bucket/env/cache', self.bound, **opts)

    def test_s3_read_returns_only_a_verified_contract(self):
        def fetch(argv, **kwargs):
            if '--fetch-owner' in argv:
                return SimpleNamespace(returncode=0, stdout=b'{"Owner":{"ID":"123456789012"}}', stderr=b'')
            key = argv[argv.index('--key') + 1]
            destination = Path(argv[argv.index('--expected-bucket-owner') - 1])
            raw = json.dumps(self.record).encode() if key.endswith('binding.json') else self.contract
            destination.write_bytes(raw)
            response = {'ServerSideEncryption': 'aws:kms',
                        'SSEKMSKeyId': 'arn:aws:kms:us-east-1:123456789012:key/abcd-1234',
                        'VersionId': 'v1', 'Metadata': {'sha256': digest(raw)}}
            return SimpleNamespace(returncode=0, stdout=json.dumps(response).encode(), stderr=b'')
        with patch.object(m.subprocess, 'run', side_effect=fetch):
            self.assertEqual(m.read_s3('s3://bucket/env/cache', self.bound,
                                       expected_bucket_owner='123456789012',
                                       kms_key_arn='arn:aws:kms:us-east-1:123456789012:key/abcd-1234'), self.contract)

    def test_s3_rejects_bad_owner_key_and_partial_or_unversioned_reads(self):
        key = 'arn:aws:kms:us-east-1:123456789012:key/abcd-1234'
        with self.assertRaises(ValueError):
            m.read_s3('s3://bucket/env/cache', self.bound, expected_bucket_owner=None, kms_key_arn=key)
        with self.assertRaises(ValueError):
            m.publish_s3('s3://bucket/env/cache', self.bound, self.contract,
                         expected_bucket_owner='123456789012',
                         kms_key_arn='arn:aws:kms:us-east-1:999999999999:key/abcd-1234')

        def partial(argv, **kwargs):
            if argv[1] == 'get-object' and argv[argv.index('--key') + 1].endswith('binding.json'):
                raw = json.dumps(self.record).encode()
                Path(argv[argv.index('--expected-bucket-owner') - 1]).write_bytes(raw)
                metadata = {'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': key,
                            'VersionId': 'null', 'Metadata': {'sha256': digest(raw)}}
                return SimpleNamespace(returncode=0, stdout=json.dumps(metadata).encode(), stderr=b'')
            return SimpleNamespace(returncode=1, stdout=b'', stderr=b'NoSuchKey')
        with patch.object(m.subprocess, 'run', side_effect=partial), self.assertRaises(ValueError):
            m.read_s3('s3://bucket/env/cache', self.bound, expected_bucket_owner='123456789012', kms_key_arn=key)

    def test_s3_publish_refuses_overwrite_and_partial_conflict(self):
        key = 'arn:aws:kms:us-east-1:123456789012:key/abcd-1234'
        calls = []
        def conflicting(argv, **kwargs):
            calls.append(argv)
            return SimpleNamespace(returncode=1, stdout=b'', stderr=b'PreconditionFailed')
        with patch.object(m.subprocess, 'run', side_effect=conflicting), self.assertRaises(ValueError):
            m.publish_s3('s3://bucket/env/cache', self.bound, self.contract,
                         expected_bucket_owner='123456789012', kms_key_arn=key)
        self.assertTrue(calls[0][calls[0].index('--key') + 1].endswith('/contract.json'))
        self.assertIn('--if-none-match', calls[0])

    def test_s3_publish_recovers_matching_partial_contract_then_writes_marker(self):
        key = 'arn:aws:kms:us-east-1:123456789012:key/abcd-1234'
        calls = []
        def race(argv, **kwargs):
            calls.append(argv)
            name = argv[2]
            keyname = argv[argv.index('--key') + 1]
            if name == 'put-object' and keyname.endswith('/contract.json'):
                return SimpleNamespace(returncode=1, stdout=b'', stderr=b'PreconditionFailed')
            if name == 'get-object':
                if keyname.endswith('/binding.json'):
                    return SimpleNamespace(returncode=1, stdout=b'', stderr=b'NoSuchKey')
                dest = Path(argv[argv.index('--expected-bucket-owner') - 1])
                dest.write_bytes(self.contract)
                info = {'VersionId': 'existing-v1', 'ServerSideEncryption': 'aws:kms',
                        'SSEKMSKeyId': key, 'Metadata': {'sha256': digest(self.contract)}}
                return SimpleNamespace(returncode=0, stdout=json.dumps(info).encode(), stderr=b'')
            info = {'VersionId': 'marker-v1', 'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': key}
            return SimpleNamespace(returncode=0, stdout=json.dumps(info).encode(), stderr=b'')
        with patch.object(m.subprocess, 'run', side_effect=race):
            self.assertEqual(m.publish_s3('s3://bucket/env/cache', self.bound, self.contract,
                                          expected_bucket_owner='123456789012', kms_key_arn=key), self.record)
        puts = [c for c in calls if c[2] == 'put-object']
        self.assertEqual(len(puts), 2)
        self.assertTrue(puts[1][puts[1].index('--key') + 1].endswith('/binding.json'))


if __name__ == '__main__':
    unittest.main()

"""Pinned DDL is parsed explicitly; semantic column drift cannot pass verification."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
from build_reference_schema_contracts import parse_tables, apply_column_alterations, strip_comments
from reference_postgres import PostgresCollector, SchemaSetCollector


class SchemaContracts(unittest.TestCase):
    def test_types_columns_primary_key_and_actual_alteration(self):
        sql = """-- discarded comment
CREATE TABLE kernel.sample (
 id character varying(28),
 code numeric (12, 2) NOT NULL,
 changed timestamp,
 marker varchar(40) DEFAULT '--,/*literal*/',
 CONSTRAINT pk_sample PRIMARY KEY (id)
);
ALTER TABLE kernel.sample ALTER COLUMN marker TYPE varchar(100);
"""
        tables = parse_tables(sql)
        self.assertEqual(tables['kernel.sample'][0], {'name': 'id', 'type': 'character varying(28)', 'nullable': False})
        self.assertEqual(tables['kernel.sample'][1]['type'], 'numeric(12,2)')
        self.assertEqual(tables['kernel.sample'][2]['type'], 'timestamp without time zone')
        apply_column_alterations(sql, tables)
        self.assertEqual(tables['kernel.sample'][3]['type'], 'character varying(100)')
        self.assertIn("'--,/*literal*/'", strip_comments(sql))

    def test_unknown_syntax_and_structural_changes_cannot_be_silently_ignored(self):
        for sql in ['CREATE TABLE "quoted".sample(id text);', 'CREATE TABLE kernel.sample(id custom_type);',
                    'CREATE TABLE kernel.sample(id text, id text);', 'CREATE TABLE kernel.sample(id text',
                    'CREATE TABLE kernel.sample(id text); /* unfinished']:
            with self.subTest(sql=sql), self.assertRaises(ValueError): parse_tables(sql)
        tables = parse_tables('CREATE TABLE kernel.sample(id text);')
        for sql in ['ALTER TABLE kernel.sample ADD COLUMN hidden text;',
                    'ALTER TABLE kernel.sample ALTER COLUMN id SET NOT NULL;',
                    'ALTER TABLE kernel.sample ADD CONSTRAINT pk PRIMARY KEY(id);']:
            with self.subTest(sql=sql), self.assertRaises(ValueError): apply_column_alterations(sql, tables)

    def test_collector_requires_exact_database_column_type_and_nullability(self):
        contract = {'database': 'mosip_kernel', 'version': 'a' * 40, 'repository': 'fixture://pinned-source',
            'source_files_sha256': {'ddl.sql': 'b' * 64}, 'scope': 'column contract', 'excluded': [],
            'tables': {'kernel.sample': [{'name': 'id', 'type': 'text', 'nullable': False}]}}
        class Commands:
            def __init__(self): self.calls = []; self.result = {'database': contract['database'], 'tables': copy.deepcopy(contract['tables'])}
            def invoke(self, phase, argv, **kwargs):
                self.calls.append((phase, argv, kwargs)); return json.dumps(self.result).encode()
        commands = Commands()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / 'service'; path.write_bytes(b'protected-service'); path.chmod(0o600)
            with patch.dict(os.environ, {'PGSERVICEFILE': str(path)}, clear=True):
                collector = PostgresCollector(commands, path, hashlib.sha256(path.read_bytes()).hexdigest(), 'schema_main')
                report = json.loads(collector.verify_schema(contract))
                self.assertEqual(report['tables_verified'], 1)
                self.assertFalse(report['data_contents_accepted'])
                self.assertIn(b'pg_attribute', commands.calls[-1][2]['input'])
                for result in [{'database': 'wrong', 'tables': contract['tables']},
                               {'database': contract['database'], 'tables': {}},
                               {'database': contract['database'], 'tables': {'kernel.sample': [{'name': 'id', 'type': 'integer', 'nullable': False}]}},
                               {'database': contract['database'], 'tables': {'kernel.sample': [{'name': 'id', 'type': 'text', 'nullable': True}]}}]:
                    commands.result = result
                    with self.subTest(result=result), self.assertRaises(ValueError): collector.verify_schema(contract)
                commands.result = {'connected_database': 'postgres', 'databases': ['postgres']}
                self.assertTrue(collector.prove_fresh_cluster())
                commands.result['databases'].append('mosip_kernel')
                with self.assertRaises(ValueError): collector.prove_fresh_cluster()
                other = PostgresCollector(commands, path, hashlib.sha256(path.read_bytes()).hexdigest(), 'schema_other')
                self.assertNotEqual(collector.phase_prefix, other.phase_prefix)


    def test_full_schema_packet_binds_all_database_collectors_and_rejects_drift(self):
        class Commands:
            def __init__(self): self.calls = []; self.bad = None
            def invoke(self, phase, argv, **kwargs):
                self.calls.append(phase)
                service = next(a for a in argv if a.startswith('--dbname=service=')).split('=')[-1]
                if service == 'admin': value = {'connected_database': 'postgres', 'databases': ['postgres']}
                else: value = {'database': service, 'tables': {} if self.bad == service else {'fixture.sample': [{'name': 'id', 'type': 'text', 'nullable': False}]}}
                if b'pg_constraint' in kwargs.get('input',b''): value={'fixture.sample': []}
                return json.dumps(value).encode()
        commands = Commands()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); service = root / 'services'; service.write_bytes(b'fixture services'); service.chmod(0o600)
            sources, contracts, collectors = [], {}, {}
            for index in range(15):
                db = 'mosip_fixture' + str(index); pin = format(index + 1, '040x')
                sources.append({'purpose': 'schema:' + db, 'status': 'resolved', 'commit': pin, 'repository': 'fixture://source'})
                contracts[db] = {'database': db, 'version': pin, 'repository': 'fixture://source',
                    'constraints': {'fixture.sample': []}, 'check_constraints': {'fixture.sample': []},
                    'source_files_sha256': {'ddl.sql': 'a' * 64}, 'scope': 'fixture column contract', 'excluded': [],
                    'tables': {'fixture.sample': [{'name': 'id', 'type': 'text', 'nullable': False}]}}
                collectors[db] = PostgresCollector(commands, service, hashlib.sha256(service.read_bytes()).hexdigest(), db)
            lock = root / 'lock'; lock.write_text(json.dumps({'resolved_config_data_sources': sources}))
            lock_sha = hashlib.sha256(lock.read_bytes()).hexdigest()
            packet = root / 'contracts'; packet.write_text(json.dumps({'schema_version': 1, 'lock_sha256': lock_sha,
                'contracts': contracts, 'runtime_accepted': False, 'source_scripts_executed': False}))
            packet_sha = hashlib.sha256(packet.read_bytes()).hexdigest()
            fresh = PostgresCollector(commands, service, hashlib.sha256(service.read_bytes()).hexdigest(), 'admin')
            group = SchemaSetCollector(packet, packet_sha, lock, lock_sha, collectors, fresh)
            with patch.dict(os.environ, {'PGSERVICEFILE': str(service)}, clear=True):
                self.assertTrue(group.prove_fresh())
                report = json.loads(group.verify())
                self.assertEqual(report['applied_version'], group.version)
                self.assertEqual(len(report['databases']), 15)
                self.assertEqual(len(set(commands.calls)), len(commands.calls))
                original=packet.read_bytes()
                for field in ['constraints','check_constraints']:
                    downgraded=json.loads(original)
                    downgraded['contracts']['mosip_fixture0'].pop(field)
                    packet.write_text(json.dumps(downgraded))
                    reviewed_downgrade=hashlib.sha256(packet.read_bytes()).hexdigest()
                    calls=len(commands.calls)
                    with self.subTest(downgrade=field),self.assertRaises(ValueError):
                        SchemaSetCollector(packet,reviewed_downgrade,lock,lock_sha,collectors,fresh)
                    self.assertEqual(calls,len(commands.calls))
                packet.write_bytes(original)
                commands.bad = 'mosip_fixture7'
                with self.assertRaises(ValueError): group.verify()
                packet.write_text('{}')
                calls = len(commands.calls)
                with self.assertRaises(ValueError): group.verify()
                self.assertEqual(calls, len(commands.calls))


if __name__ == '__main__': unittest.main()

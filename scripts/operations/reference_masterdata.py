"""Read-only source-content and exact known-seed checks for masterdata seeding."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re

from reference_postgres import PostgresCollector
from reference_runtime import read_bound, decode_json

IMAGE = 'sha256:72fa7caff319d45d379b50b1fe535be32d0c0df282a8ea38c385ee7d93ddc559'
WRITER_SHA = '582002078641b24c9bcf3e3fb5a8d58977773b0f7458bc9ed67378bb0d1cb23a'
ORDER_SHA = 'e18d7f9002838336e455d639702d9084d98dd089be34f18954346f276852b9a2'
PARSERS = {'pandas': '1.3.3', 'openpyxl': '3.0.9', 'numpy': '1.21.2', 'sqlalchemy': '1.4.23'}
SETTINGS = "SET LOCAL TimeZone='UTC'; SET LOCAL DateStyle='ISO,MDY'; SET LOCAL extra_float_digits=1;\n"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def projection(columns, prefix=''):
    if not columns or any(not re.fullmatch('[a-z_][a-z0-9_]*', c) for c in columns):
        raise ValueError('Plain explicit source projection columns required')
    return 'jsonb_build_array(' + ','.join(prefix + '"' + c + '"::text' for c in columns) + ')::text'


class MasterdataCollector:
    def __init__(self, postgres, contract, schema, lock, initialization_window):
        if type(postgres) is not PostgresCollector:
            raise ValueError('Concrete read-only PostgreSQL collector required')
        self.postgres, self.commands = postgres, postgres.commands
        self.contract_record, self.schema_record, self.lock_record = contract, schema, lock
        self.window = dict(initialization_window)
        self.preflight()

    def controller_binding(self):
        return {'kind': 'postgres-masterdata', 'bound_files': sorted([
            (str(Path(r['path']).absolute()), r['sha256']) for r in (self.contract_record, self.schema_record, self.lock_record)] +
            [(str(self.postgres.path), self.postgres.sha)]), 'service': self.postgres.service, 'initialization_window': self.window}

    def preflight(self):
        def read(record, private):
            if set(record) != {'path', 'sha256'}: raise ValueError('Exact independent artifact binding required')
            raw = read_bound(record['path'], record['sha256'], private=private)
            if len(raw) > 4 * 1024 * 1024: raise ValueError('Oversized source contract')
            return decode_json(raw)
        value, schema, lock = read(self.contract_record, False), read(self.schema_record, False), read(self.lock_record, False)
        if set(value) != {'schema_version', 'version', 'source', 'parser_versions', 'baseline', 'tables', 'runtime_accepted'} or value['schema_version'] != 1 or value['runtime_accepted'] is not False or value['parser_versions'] != PARSERS:
            raise ValueError('Exact source-derived masterdata contract required')
        body = {k: v for k, v in value.items() if k != 'version'}
        if value['version'] != hashlib.sha256(canonical(body)).hexdigest(): raise ValueError('Masterdata contract version changed')
        source = value['source']
        if source.get('consumer_digest') != IMAGE or source.get('writer_sha256') != WRITER_SHA or source.get('table_order_sha256') != ORDER_SHA or source.get('schema_packet_sha256') != self.schema_record['sha256']:
            raise ValueError('Unreviewed masterdata source consumer or schema packet')
        for purpose, field in [('masterdata-loader', 'data_source'), ('schema:mosip_master', 'schema_source')]:
            rows = [r for r in lock['resolved_config_data_sources'] if r['purpose'] == purpose and r['status'] == 'resolved']
            if len(rows) != 1 or source.get(field) != {k: rows[0][k] for k in ('commit', 'repository')}:
                raise ValueError('Masterdata contract differs from independently locked Git source')
        images = [r for r in lock['reference_image_manifests'] if r['repository'] == 'mosipid/masterdata-loader']
        if len(images) != 1 or images[0]['linux_amd64_digest'] != IMAGE: raise ValueError('Wrong masterdata consumer image')
        files = source.get('files_sha256')
        if not isinstance(files, dict) or len(files) != 37 or any(not re.fullmatch('[a-z_]+\.xlsx', k) or not re.fullmatch('[0-9a-f]{64}', v) for k, v in files.items()):
            raise ValueError('Exact reviewed workbook inventory required')
        seeds = source.get('seed_files_sha256')
        if not isinstance(seeds, dict) or len(seeds) != 16 or 'db_scripts/mosip_master/dml.sql' not in seeds or any(not re.fullmatch(r'db_scripts/mosip_master/(?:dml\.sql|dml/[a-z_-]+\.csv)', k) or not re.fullmatch('[0-9a-f]{64}', v) for k, v in seeds.items()):
            raise ValueError('Exact locked fifteen-table seed include closure required')
        if schema.get('lock_sha256') != self.lock_record['sha256'] or 'mosip_master' not in schema.get('contracts', {}):
            raise ValueError('Schema packet differs from independently reviewed lock')
        self.schema = schema['contracts']['mosip_master']
        pin = source['schema_source']
        if self.schema['version'] != pin['commit'] or self.schema['repository'] != pin['repository'] or len(self.schema['tables']) != 63 or set(value['tables']) != set(self.schema['tables']):
            raise ValueError('Complete locked 63-table safety boundary required')
        loaded = {'master.' + name[:-5] for name in files}
        seed_tables = {'master.' + Path(name).stem.removeprefix('master-') for name in seeds if name.endswith('.csv')}
        dynamic = source.get('seed_dynamic_columns')
        if not isinstance(dynamic, dict) or set(dynamic) != seed_tables:
            raise ValueError('Complete source-derived dynamic seed timestamp inventory required')
        for table, columns in dynamic.items():
            allowed = {c['name'] for c in self.schema['tables'].get(table, []) if c['type'].startswith('timestamp')}
            if not isinstance(columns, list) or not columns or len(set(columns)) != len(columns) or not set(columns).issubset(allowed):
                raise ValueError('Only independently sourced timestamp columns may vary during seeding')
        workbook_dynamic = source.get('workbook_dynamic_columns')
        if not isinstance(workbook_dynamic, dict) or set(workbook_dynamic) != loaded:
            raise ValueError('Complete source-derived workbook timestamp inventory required')
        for table, columns in workbook_dynamic.items():
            allowed = {c['name'] for c in self.schema['tables'][table] if c['type'].startswith('timestamp')}
            if not isinstance(columns, list) or 'cr_dtimes' not in columns or len(set(columns)) != len(columns) or not set(columns).issubset(allowed):
                raise ValueError('Only independently sourced timestamp columns may vary during workbook import')
        for table, row in value['tables'].items():
            names = [c['name'] for c in self.schema['tables'][table]]
            if set(row) != {'columns', 'rows', 'data_sha256', 'loaded', 'dynamic_time_columns'} or row['loaded'] is not (table in loaded) or type(row['rows']) is not int or row['rows'] < 0 or not re.fullmatch('[0-9a-f]{64}', row['data_sha256']) or not isinstance(row['columns'], list) or len(set(row['columns'])) != len(row['columns']) or not set(row['columns']).issubset(names):
                raise ValueError('Exact source table/content projection required')
            projection(row['columns'])
            expected_dynamic = workbook_dynamic[table] if row['loaded'] else dynamic.get(table, []) if row['rows'] else []
            if row['dynamic_time_columns'] != expected_dynamic or row['columns'] != [name for name in names if name not in expected_dynamic]:
                raise ValueError('Content checks require every source column except independently bounded dynamic timestamps')
            if row['loaded'] and ('cr_by' not in row['columns'] or 'cr_dtimes' not in names):
                raise ValueError('Pinned audit-field overwrite must be checked separately')
        if not isinstance(value['baseline'], dict) or set(value['baseline']) != set(self.schema['tables']):
            raise ValueError('Complete source-seed baseline required before truncation')
        for table, row in value['baseline'].items():
            expected_dynamic = dynamic.get(table, [])
            if set(row) != {'columns', 'rows', 'data_sha256', 'dynamic_time_columns'} or row['dynamic_time_columns'] != expected_dynamic or row['columns'] != [c['name'] for c in self.schema['tables'][table] if c['name'] not in expected_dynamic] or type(row['rows']) is not int or row['rows'] < 0 or not re.fullmatch('[0-9a-f]{64}', row['data_sha256']):
                raise ValueError('Exact all-column seed baseline required')
        base = {'not_before', 'not_after', 'seed_not_before', 'seed_not_after'}
        if set(self.window) not in (base, base | {'loaded_not_before'}): raise ValueError('Separate retained schema-seed and workbook initialization windows required')
        self.lower, self.upper = [datetime.datetime.fromisoformat(self.window[k].replace('Z', '+00:00')) for k in ('not_before', 'not_after')]
        # A recovery review is issued after the workbook rows were loaded, so its own window cannot contain them. It carries the instant the interrupted initialization record was
        # first written (nothing is loaded before it) as the lower bound for the LOADED tables only; the bounded window stays the fresh-initialization window.
        self.loaded_lower = self.lower
        if 'loaded_not_before' in self.window:
            self.loaded_lower = datetime.datetime.fromisoformat(self.window['loaded_not_before'].replace('Z', '+00:00'))
            if (self.loaded_lower.tzinfo is None or self.loaded_lower > self.lower or self.upper - self.loaded_lower > datetime.timedelta(hours=72)):
                raise ValueError('The retained workbook load bound must precede the review window and stay within three days')
        self.seed_lower, self.seed_upper = [datetime.datetime.fromisoformat(self.window[k].replace('Z', '+00:00')) for k in ('seed_not_before', 'seed_not_after')]
        if self.lower.tzinfo is None or self.upper.tzinfo is None or not datetime.timedelta(0) < self.upper - self.lower <= datetime.timedelta(hours=6) or self.upper > self.commands.expiry:
            raise ValueError('Bounded independently reviewed initialization window required')
        if self.seed_lower.tzinfo is None or self.seed_upper.tzinfo is None or not datetime.timedelta(0) < self.seed_upper - self.seed_lower <= datetime.timedelta(hours=6) or self.seed_upper > self.lower:
            raise ValueError('Schema seed window must be independently bounded before workbook initialization')
        read_bound(self.postgres.path, self.postgres.sha)
        self.contract, self.version = value, value['version']

    def _inventory(self):
        sql = "SELECT json_build_object('database',current_database(),'tables',COALESCE(json_agg(n.nspname||'.'||c.relname ORDER BY n.nspname,c.relname),'[]'::json)) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN ('r','p') AND n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema';"
        if self.postgres._query(sql) != {'database': 'mosip_master', 'tables': sorted(self.schema['tables'])}:
            raise ValueError('Unknown database/table could be affected by cascading initialization')

    def prove_fresh(self):
        self.preflight()
        if not self.lower <= self.commands.now() < self.upper: raise ValueError('Fresh initialization window expired or not active')
        settings = self.postgres._query("SELECT json_build_object('date_style',current_setting('DateStyle'),'time_zone',current_setting('TimeZone'),'client_override',(SELECT bool_or(source='client') FROM pg_settings WHERE name IN ('DateStyle','TimeZone')));")
        if not isinstance(settings, dict) or set(settings) != {'date_style', 'time_zone', 'client_override'} or settings['date_style'] != 'ISO, MDY' or settings['time_zone'] not in {'UTC', 'Etc/UTC'} or settings['client_override'] is not False:
            raise ValueError('Pinned dates require source database MDY and UTC defaults without a client override')
        self.postgres.verify_schema(self.schema); self._inventory()
        self._contents(self.contract['baseline'], baseline=True)
        return True

    def verify(self):
        self.preflight(); self.postgres.verify_schema(self.schema); self._inventory()
        result = self._contents(self.contract['tables'])
        return json.dumps({'status': 'verified', 'applied_version': self.version, 'contract_sha256': self.contract_record['sha256'],
                           'tables': result, 'full_mosip_functional_acceptance': False}, sort_keys=True).encode()

    def _contents(self, tables, baseline=False):
        result = {}
        for table, expected in sorted(tables.items()):
            schema, name = table.split('.')
            audit = '0'
            if expected['dynamic_time_columns']:
                loaded = expected.get('loaded', False)
                lower = (self.loaded_lower if loaded else self.seed_lower).astimezone(datetime.timezone.utc).replace(tzinfo=None).isoformat()
                upper = (self.upper if loaded else self.seed_upper).astimezone(datetime.timezone.utc).replace(tzinfo=None).isoformat()
                checks = ["cr_by IS DISTINCT FROM 'admin'"] if loaded else []
                for column in expected['dynamic_time_columns']:
                    checks.append('"' + column + '" IS NULL OR "' + column + '" < TIMESTAMP \'' + lower + '\' OR "' + column + '" > TIMESTAMP \'' + upper + "'")
                audit = 'CASE WHEN ' + ' OR '.join(checks) + ' THEN 1 ELSE 0 END'
            sql = SETTINGS + ('/* masterdata-baseline */\n' if baseline else '') + "SELECT json_build_object('rows',count(*),'data_sha256',encode(sha256(convert_to(COALESCE(string_agg(p,E'\\n' ORDER BY p COLLATE \"C\"),''),'UTF8')),'hex'),'invalid_audit_rows',COALESCE(sum(a),0)) FROM (SELECT " + projection(expected['columns']) + ' AS p,' + audit + ' AS a FROM "' + schema + '"."' + name + '") r;'
            actual = self.postgres._query(sql)
            if actual != {'rows': expected['rows'], 'data_sha256': expected['data_sha256'], 'invalid_audit_rows': 0}:
                raise ValueError('Actual masterdata contents or initialization audit fields differ from pinned source: ' + table)
            result[table] = actual
        return result

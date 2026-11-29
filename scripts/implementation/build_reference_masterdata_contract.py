#!/usr/bin/env python3
"""Derive exact initial-data expectations with the immutable consumer's parser.

Run inside the reviewed masterdata image with no network and a private local
PostgreSQL 15.19 Unix socket. Expected rows come only from locked workbooks,
typed VALUES queries and seed CSVs copied into session-local temporary tables.
No deployed application contents supply expected truth. Optional
fixture replay executes only the unchanged upload_xlsx function, not its main,
entrypoint, Git fetch or API helpers. No production inputs are used.
"""
import argparse
import ast
import csv
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'operations'))
from reference_masterdata import MasterdataCollector, PARSERS, WRITER_SHA, ORDER_SHA, projection, canonical
from reference_postgres import PostgresCollector
from reference_runtime import Commands
from reference_initialization import run_initialization
from prepare_reference_masterdata_sources import seed_operations
from build_reference_schema_contracts import strip_comments, parse_tables, normalized_type


def source_default(sql, column):
    """Only independently pinned, literal defaults may supply omitted cells."""
    lines = re.findall(r'^\s*' + re.escape(column['name']) + r'\s+([^\n]+)$', strip_comments(sql), re.M | re.I)
    if len(lines) != 1: raise ValueError('Unambiguous source column declaration required')
    declaration = lines[0].strip().rstrip(',').strip()
    parts = re.split(r'\s+DEFAULT\s+', declaration, flags=re.I)
    if len(parts) > 2: raise ValueError('Unsupported source default')
    dtype = re.sub(r'\s+(?:NOT\s+)?NULL$', '', parts[0], flags=re.I)
    if normalized_type(dtype) != column['type']: raise ValueError('Source declaration type changed')
    if len(parts) == 1: return None
    values = {'FALSE': False, 'TRUE': True, 'NULL': None}
    if parts[1].upper() not in values: raise ValueError('Nonliteral source default requires an explicit adapter')
    return values[parts[1].upper()]


def empty_legacy_headers(filename, unknown_columns, row_count):
    # The pinned writer sends an empty DataFrame to append-mode to_sql, whose
    # zero-row insert does not reference these retired columns. Never drop a
    # cell, change the workbook, or permit a nonempty legacy identity import.
    return (filename in {'user_detail.xlsx', 'user_detail_h.xlsx'} and row_count == 0
            and set(unknown_columns) == {'uin', 'email', 'mobile'})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'lock', 'socket', 'output'): p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--port', type=int, default=55439)
    p.add_argument('--execute-local-consumer', action='store_true')
    a = p.parse_args(); os.umask(0o077)
    import pandas as pd
    import openpyxl
    import numpy as np
    import sqlalchemy
    import psycopg2
    versions = {'pandas': pd.__version__, 'openpyxl': openpyxl.__version__, 'numpy': np.__version__, 'sqlalchemy': sqlalchemy.__version__}
    if versions != PARSERS: raise ValueError('Only the exact immutable consumer parser versions are accepted')
    writer = Path('/home/mosip/lib/upload_masterdata.py').read_bytes()
    order_raw = Path('/home/mosip/lib/table_order').read_bytes()
    if hashlib.sha256(writer).hexdigest() != WRITER_SHA or hashlib.sha256(order_raw).hexdigest() != ORDER_SHA:
        raise ValueError('Immutable consumer source bytes differ from review')
    if a.output.exists() or any(p.is_symlink() for p in (a.output.absolute(), *a.output.absolute().parents)):
        raise ValueError('Fresh canonical private output required')
    a.output.mkdir(mode=0o700, parents=True)
    source = json.loads((a.source / 'source.json').read_bytes())
    schema_path = a.source / 'schema.json'; schema_raw = schema_path.read_bytes()
    if hashlib.sha256(schema_raw).hexdigest() != source['schema_packet_sha256']:
        raise ValueError('Staged schema bytes changed')
    schema = json.loads(schema_raw)['contracts']['mosip_master']
    actual_files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (a.source / 'xlsx').iterdir() if p.is_file() and not p.is_symlink()}
    if actual_files != source['files_sha256']: raise ValueError('Workbooks differ from reviewed Git blobs')
    order = [s.strip() for s in order_raw.decode().splitlines() if not s.strip().startswith('#')]
    if len(set(order)) != len(order) or any(name[:-5] not in order for name in actual_files):
        raise ValueError('Workbook selection differs from the consumer table order')
    frames, incompatibilities, empty_headers = {}, [], []
    for filename in sorted(actual_files):
        table = 'master.' + filename[:-5]
        frame = pd.read_excel(a.source / 'xlsx' / filename, dtype={'apptyp_code': str})
        frame['cr_by'] = 'admin'
        names = [str(c) for c in frame.columns]
        unknown = sorted(set(names) - {c['name'] for c in schema['tables'][table]})
        if unknown and empty_legacy_headers(filename, unknown, len(frame.index)):
            empty_headers.append({'workbook': filename, 'rows': 0, 'retired_headers': unknown,
                                  'original_workbook_and_writer_unchanged': True})
        elif len(set(names)) != len(names) or unknown:
            incompatibilities.append({'workbook': filename, 'table': table, 'unknown_columns': unknown,
                                      'duplicate_columns': len(set(names)) != len(names)})
        frames[filename] = frame
    compatibility = {'source_compatible': not incompatibilities, 'incompatibilities': incompatibilities,
                     'empty_legacy_header_workbooks': empty_headers, 'observation_phase': 'source_preflight',
                     'workbooks_checked': len(frames), 'unchanged_writer_executed': False,
                     'production_inputs_used': False, 'capacity_apply_performed': False}
    (a.output / 'source-compatibility.json').write_text(json.dumps(compatibility, indent=2) + '\n')
    if incompatibilities:
        raise ValueError('Pinned workbook/schema incompatibility before destructive writer: ' + json.dumps(incompatibilities))
    source['workbook_dynamic_columns'] = {}
    for filename, frame in frames.items():
        table = 'master.' + filename[:-5]
        dynamic = []
        for column in schema['tables'][table]:
            if not column['type'].startswith('timestamp'): continue
            if column['name'] == 'cr_dtimes': dynamic.append(column['name']); continue
            if column['name'] not in frame.columns: continue
            values = list(frame[column['name']].dropna())
            if values and all(isinstance(value, str) and value == 'now()' for value in values):
                if len(values) != len(frame.index): raise ValueError('Mixed NULL/dynamic workbook timestamps require an explicit adapter')
                dynamic.append(column['name'])
            elif any(isinstance(value, str) and 'now' in value.lower() for value in values):
                raise ValueError('Mixed dynamic workbook timestamps require an explicit source adapter')
        source['workbook_dynamic_columns'][table] = dynamic
    declarations = {}
    for filename, expected in schema['source_files_sha256'].items():
        raw = (a.source / 'ddl' / filename).read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected: raise ValueError('Source DDL changed')
        for table in parse_tables(raw.decode()):
            if table in declarations: raise ValueError('Repeated source table declaration')
            declarations[table] = raw.decode()
    operations = seed_operations((a.source / 'ddl/db_scripts/mosip_master/dml.sql').read_bytes())
    source['seed_dynamic_columns'] = {}
    for operation in operations:
        table = operation['table']
        with (a.source / 'ddl' / operation['path']).open(encoding='utf-8-sig', newline='') as stream:
            rows = list(csv.reader(stream))[1:]
        dynamic = []
        for column in schema['tables'][table]:
            if column['name'] not in operation['columns'] or not column['type'].startswith('timestamp'): continue
            values = {row[operation['columns'].index(column['name'])] for row in rows}
            if values == {'now()'}: dynamic.append(column['name'])
            elif any('now' in value.lower() for value in values):
                raise ValueError('Mixed dynamic seed timestamps require an explicit source adapter')
        if not dynamic: raise ValueError('Pinned seed timestamp semantics changed')
        source['seed_dynamic_columns'][table] = dynamic
    connection = psycopg2.connect(host=str(a.socket), port=a.port, dbname='mosip_master', user='postgres')
    connection.set_session(autocommit=True)
    cursor = connection.cursor()
    cursor.execute("SELECT current_setting('server_version'),current_setting('listen_addresses'),inet_server_addr();")
    version, listen, address = cursor.fetchone()
    if not version.startswith('15.19') or listen != '' or address is not None:
        raise ValueError('Only the isolated local PostgreSQL 15.19 Unix-socket fixture is allowed')
    cursor.execute("SET TimeZone='UTC'; SET DateStyle='ISO,MDY'; SET extra_float_digits=1;")
    for name, digest in source['seed_files_sha256'].items():
        if hashlib.sha256((a.source / 'ddl' / name).read_bytes()).hexdigest() != digest:
            raise ValueError('Locked seed input changed')
    children = {name: set() for name in schema['tables']}
    for table, keys in schema['constraints'].items():
        for key in keys:
            if key['kind'] == 'f': children[key['references']['table']].add(table)
    def closure(table):
        found, pending = set(), [table]
        while pending:
            name = pending.pop()
            if name not in found: found.add(name); pending.extend(children[name])
        return found
    def fingerprint(lines):
        return hashlib.sha256('\n'.join(sorted(lines, key=lambda s: s.encode('utf8'))).encode('utf8')).hexdigest()
    expected_rows = {table: [] for table in schema['tables']}
    expected_columns = {table: [c['name'] for c in columns] for table, columns in schema['tables'].items()}
    dynamic_columns = {table: [] for table in schema['tables']}
    seed_sql = (a.source / 'ddl/db_scripts/mosip_master/dml.sql').read_bytes()
    for index, operation in enumerate(operations):
        table = operation['table']; namespace, name = table.split('.')
        for affected in closure(table):
            expected_rows[affected], dynamic_columns[affected] = [], []
            expected_columns[affected] = [c['name'] for c in schema['tables'][affected]]
        dynamic_columns[table] = source['seed_dynamic_columns'][table][:]
        expected_columns[table] = [c['name'] for c in schema['tables'][table] if c['name'] not in dynamic_columns[table]]
        temporary = 'source_seed_' + str(index)
        fields = []
        for column in schema['tables'][table]:
            default = source_default(declarations[table], column)
            literal = 'NULL' if default is None else 'TRUE' if default else 'FALSE'
            fields.append('"' + column['name'] + '" ' + column['type'] + ' DEFAULT ' + literal)
        cursor.execute('CREATE TEMP TABLE "' + temporary + '" (' + ','.join(fields) + ');')
        sql = 'COPY "' + temporary + '" (' + ','.join('"' + c + '"' for c in operation['columns']) + ") FROM STDIN WITH (FORMAT CSV, HEADER TRUE, DELIMITER ',');"
        with (a.source / 'ddl' / operation['path']).open('rb') as stream: cursor.copy_expert(sql, stream)
        cursor.execute('SELECT ' + projection(expected_columns[table]) + ' FROM "' + temporary + '";')
        expected_rows[table] = [row[0] for row in cursor.fetchall()]
        cursor.execute('DROP TABLE "' + temporary + '";')
    baseline = {table: {'columns': expected_columns[table][:], 'rows': len(lines), 'data_sha256': fingerprint(lines),
                        'dynamic_time_columns': dynamic_columns[table][:]}
                for table, lines in expected_rows.items()}
    processed = set()
    for table_name in order:
        table = 'master.' + table_name
        file = a.source / 'xlsx' / (table_name + '.xlsx')
        if file.name not in actual_files: continue
        columns = schema['tables'][table]
        names = [row['name'] for row in columns if row['name'] not in source['workbook_dynamic_columns'][table]]
        lines = []
        frame = frames[file.name].copy()
        names = [row['name'] for row in columns if row['name'] not in source['workbook_dynamic_columns'][table]]
        for column in columns:
            if column['name'] not in frame.columns and column['name'] != 'cr_dtimes':
                default = source_default(declarations[table], column)
                if default is None and not column['nullable']: raise ValueError('Missing required source workbook cell')
                frame[column['name']] = default
        types = {row['name']: row['type'] for row in columns}
        if len(set(names)) != len(names) or not set(names).issubset(types):
            raise ValueError('Workbook columns differ from source DDL')
        values = []
        for row in frame[names].itertuples(index=False, name=None):
            result = []
            for value in row:
                if pd.isna(value): value = None
                elif hasattr(value, 'to_pydatetime'): value = value.to_pydatetime()
                elif hasattr(value, 'item'): value = value.item()
                result.append(value)
            values.append(result)
        # PostgreSQL performs only type normalization of source VALUES here;
        # no application table is read or written to derive expectations.
        for start in range(0, len(values), 200):
            chunk = values[start:start + 200]
            typed = '(' + ','.join('CAST(%s AS ' + types[name] + ')' for name in names) + ')'
            sql = 'SELECT ' + projection(names) + ' FROM (VALUES ' + ','.join(typed for _ in chunk) + ') AS v(' + ','.join('"' + name + '"' for name in names) + ');'
            cursor.execute(sql, [v for row in chunk for v in row])
            lines.extend(row[0] for row in cursor.fetchall())
        for affected in closure(table):
            if affected in processed and affected != table and expected_rows[affected]:
                raise ValueError('Source order would erase an already imported workbook')
            expected_rows[affected], dynamic_columns[affected] = [], []
            expected_columns[affected] = [c['name'] for c in schema['tables'][affected]]
        expected_rows[table], expected_columns[table] = lines, names
        dynamic_columns[table] = source['workbook_dynamic_columns'][table][:]
        processed.add(table)
    tables = {table: {'columns': expected_columns[table], 'rows': len(lines), 'data_sha256': fingerprint(lines), 'loaded': table in processed,
                      'dynamic_time_columns': dynamic_columns[table]}
              for table, lines in sorted(expected_rows.items())}
    contract = {'schema_version': 1, 'source': source, 'parser_versions': versions, 'baseline': baseline, 'tables': tables, 'runtime_accepted': False}
    contract['version'] = hashlib.sha256(canonical(contract)).hexdigest()
    contract_path = a.output / 'masterdata-contract.json'; contract_path.write_text(json.dumps(contract, sort_keys=True, indent=2) + '\n')
    checks = ['exact_consumer_source_and_parser_versions_verified', '15_source_seed_csvs_and_cascade_effects_derived_in_temporary_tables',
              '37_locked_workbooks_and_63_table_contract_derived_from_source_values']
    if a.execute_local_consumer:
        env_before = dict(os.environ)
        try:
            for key in list(os.environ):
                if key.startswith('PG'): del os.environ[key]
            service = a.output / 'services.conf'
            service.write_text('[master]\nhost=' + str(a.socket) + '\nport=' + str(a.port) + '\nuser=postgres\ndbname=mosip_master\nconnect_timeout=5\n')
            os.environ['PGSERVICEFILE'] = str(service.absolute())
            os.environ['KIT_OPERATION_GUARD'] = 'environment/local-data-validation'
            now = datetime.datetime.now(datetime.timezone.utc)
            expiry = now + datetime.timedelta(hours=1)
            commands = Commands(a.output / 'commands', expiry.isoformat(), 'local-data-validation')
            def record(path): return {'path': str(path.absolute()), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
            collector = MasterdataCollector(PostgresCollector(commands, service, record(service)['sha256'], 'master'),
                record(contract_path), record(schema_path), record(a.lock), {'not_before': now.isoformat(), 'not_after': expiry.isoformat(),
                    **json.loads((a.socket.parent / 'seed-window.json').read_bytes())})
            tree = ast.parse(writer)
            function = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'upload_xlsx']
            if len(function) != 1: raise ValueError('Exact consumer function required')
            calls = []
            def create_engine(url):
                if url != 'postgresql://postgres:fixture@local-fixture:' + str(a.port) + '/mosip_master':
                    raise ValueError('Pinned writer left its fixture connection')
                return sqlalchemy.create_engine('postgresql+psycopg2://postgres@/mosip_master',
                    connect_args={'host': str(a.socket), 'port': a.port})
            namespace = {'pd': pd, 'os': os, 'urllib': urllib, 'dt': datetime.datetime,
                         'create_engine': create_engine, 'myprint': lambda *_: None}
            exec(compile(ast.Module(body=function, type_ignores=[]), 'locked-upload_masterdata.py', 'exec'), namespace)
            def initialize():
                calls.append('writer')
                compatibility.update(unchanged_writer_executed=True, observation_phase='writer_started')
                (a.output / 'source-compatibility.json').write_text(json.dumps(compatibility, indent=2) + '\n')
                namespace['upload_xlsx']([str(a.source / 'xlsx' / name) for name in sorted(actual_files)], order,
                                        'admin', 'postgres', 'fixture', 'local-fixture', a.port)
                compatibility['observation_phase'] = 'writer_returned'
                (a.output / 'source-compatibility.json').write_text(json.dumps(compatibility, indent=2) + '\n')
            receipt = a.output / 'masterdata-receipt.json'
            run_initialization(receipt, commands.environment, collector.version, record(contract_path)['sha256'],
                               collector.prove_fresh, initialize, collector.verify)
            checks.append('actual_unchanged_pinned_writer_seeded_private_postgresql_and_all_contents_match')
            run_initialization(receipt, commands.environment, collector.version, record(contract_path)['sha256'],
                               collector.prove_fresh, initialize, collector.verify)
            if calls != ['writer']: raise AssertionError('Writer replayed during reconciliation')
            checks.append('verified_reapply_reads_actual_contents_without_reinitializing')
            try: collector.prove_fresh()
            except ValueError: checks.append('initialized_workbook_contents_rejected_as_source_seed_baseline')
            else: raise AssertionError('Populated destination accepted')
            write_connection = psycopg2.connect(host=str(a.socket), port=a.port, dbname='mosip_master', user='postgres')
            write_connection.autocommit = True; mutation = write_connection.cursor()
            mutation.execute('SELECT ctid::text,name,cr_by,cr_dtimes,is_deleted FROM master.language LIMIT 1;')
            tid, old_name, old_actor, old_time, old_deleted = mutation.fetchone()
            for field, value, old, label in [('name', 'fixture-corruption', old_name, 'actual_cell_corruption_rejected'),
                                           ('cr_by', 'wrong-fixture-actor', old_actor, 'wrong_initialization_actor_rejected'),
                                           ('cr_dtimes', datetime.datetime(1990, 1, 1), old_time, 'stale_initialization_time_rejected'),
                                           ('is_deleted', True, old_deleted, 'defaulted_column_drift_rejected')]:
                mutation.execute('UPDATE master.language SET ' + field + '=%s WHERE ctid=%s::tid RETURNING ctid::text;', (value, tid)); tid = mutation.fetchone()[0]
                try: collector.verify()
                except ValueError: checks.append(label)
                else: raise AssertionError('Actual data/audit drift accepted')
                mutation.execute('UPDATE master.language SET ' + field + '=%s WHERE ctid=%s::tid RETURNING ctid::text;', (old, tid)); tid = mutation.fetchone()[0]
            mutation.execute('CREATE TABLE public.unreviewed_fixture(id text);')
            try: collector.verify()
            except ValueError: checks.append('unknown_cascade_target_inventory_rejected')
            else: raise AssertionError('Unknown application table accepted')
            mutation.execute('DROP TABLE public.unreviewed_fixture;')
            mutation.execute('SELECT ctid::text,eff_dtimes FROM master.device_master_h LIMIT 1;')
            tid, old_time = mutation.fetchone()
            mutation.execute("UPDATE master.device_master_h SET eff_dtimes=TIMESTAMP '1990-01-01' WHERE ctid=%s::tid RETURNING ctid::text;", (tid,)); tid = mutation.fetchone()[0]
            try: collector.verify()
            except ValueError: checks.append('actual_dynamic_workbook_timestamp_drift_rejected')
            else: raise AssertionError('Out-of-window workbook history time accepted')
            mutation.execute('UPDATE master.device_master_h SET eff_dtimes=%s WHERE ctid=%s::tid;', (old_time, tid))
            collector.verify(); write_connection.close()
        finally:
            os.environ.clear(); os.environ.update(env_before)
    connection.close()
    result = {'all_passed': True, 'checks': checks, 'workbooks': len(actual_files), 'schema_tables': len(tables),
              'final_rows': sum(r['rows'] for r in tables.values()), 'workbook_rows': sum(r['rows'] for r in tables.values() if r['loaded']),
              'source_seed_rows': sum(r['rows'] for r in baseline.values()), 'consumer_digest': source['consumer_digest'],
              'contract_sha256': hashlib.sha256(contract_path.read_bytes()).hexdigest(), 'parser_versions': versions,
              'upstream_function_executed_locally': a.execute_local_consumer, 'upstream_main_or_entrypoint_executed': False,
              'cloud_operations_performed': False, 'production_runtime_accepted': False}
    (a.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__': main()

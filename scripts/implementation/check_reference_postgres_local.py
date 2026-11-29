#!/usr/bin/env python3
"""Exercise the real collectors against an isolated local PostgreSQL 15.19 server.

Uses a fresh private Unix socket/data directory, no TCP listener and no cloud API.
Only the 15 hash-locked DDL include closures are staged and replayed; no deployment
shell script, production database, credentials or Terraform apply is used.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys

from build_reference_schema_contracts import derive, strip_comments
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'operations'))
from reference_postgres import PostgresCollector, SchemaSetCollector
from reference_runtime import Commands

KIT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pg-bin', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    output = args.output.absolute()
    if output.exists() or any(p.is_symlink() for p in (output, *output.parents)) or len(str(output / 'socket')) > 80:
        raise ValueError('Fresh canonical private output path with a short Unix socket path required')
    output.mkdir(mode=0o700, parents=True)
    binaries = args.pg_bin.resolve()
    version = subprocess.check_output([str(binaries / 'postgres'), '--version']).decode().strip()
    if version != 'postgres (PostgreSQL) 15.19': raise ValueError('Exact local PostgreSQL 15.19 test binary required')
    data, socket = output / 'data', output / 'socket'; socket.mkdir(mode=0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith('PG')}
    env['PATH'] = str(binaries) + os.pathsep + env['PATH']
    env['KIT_OPERATION_GUARD'] = 'environment/local-verification'
    service = output / 'services.conf'
    def command(label, argv, input=None):
        result = subprocess.run(argv, input=input, capture_output=True, env=env, timeout=180, check=False)
        (output / (label + '.stdout')).write_bytes(result.stdout)
        (output / (label + '.stderr')).write_bytes(result.stderr)
        if result.returncode: raise RuntimeError('Local PostgreSQL check failed; inspect private ' + label + ' diagnostics')
        return result.stdout
    lock_path = KIT / 'upstream-lock.json'; lock_raw = lock_path.read_bytes(); lock_sha = hashlib.sha256(lock_raw).hexdigest()
    contracts = derive(json.loads(lock_raw), KIT / 'private/locked-source-git')
    packet = output / 'schema-contracts.json'
    packet.write_text(json.dumps({'schema_version': 1, 'lock_sha256': lock_sha, 'contracts': contracts,
                                 'runtime_accepted': False, 'source_scripts_executed': False}, indent=2) + '\n')
    service.write_text(''.join('[' + name + ']\nhost=' + str(socket) + '\nport=55439\nuser=postgres\ndbname=' + db + '\nconnect_timeout=5\n\n'
                              for name, db in [('admin', 'postgres'), *[(db, db) for db in sorted(contracts)]]))
    env['PGSERVICEFILE'] = str(service)
    original_env = dict(os.environ)
    os.environ.clear(); os.environ.update(env)
    started = False
    checks = []
    try:
        command('initdb', [str(binaries / 'initdb'), '-D', str(data), '--username=postgres', '--auth=trust', '--no-locale', '--encoding=UTF8'])
        command('start', [str(binaries / 'pg_ctl'), '-D', str(data), '-l', str(output / 'server.log'), '-o', "-h '' -k " + str(socket) + ' -p 55439', '-w', 'start'])
        started = True
        now = datetime.datetime.now(datetime.timezone.utc)
        commands = Commands(output / 'commands', (now + datetime.timedelta(minutes=30)).isoformat(), 'local-verification')
        service_sha = hashlib.sha256(service.read_bytes()).hexdigest()
        admin = PostgresCollector(commands, service, service_sha, 'admin')
        collectors = {db: PostgresCollector(commands, service, service_sha, db) for db in contracts}
        group = SchemaSetCollector(packet, hashlib.sha256(packet.read_bytes()).hexdigest(), lock_path, lock_sha, collectors, admin)
        isolation = admin._query("SELECT json_build_object('listen_addresses', current_setting('listen_addresses'), 'unix_socket_directories', current_setting('unix_socket_directories'));")
        if isolation != {'listen_addresses': '', 'unix_socket_directories': str(socket)}:
            raise ValueError('Local PostgreSQL must use only the reviewed private Unix socket')
        checks.append('actual_server_private_socket_and_no_tcp_listener_verified')
        assert group.prove_fresh() is True
        checks.append('actual_default_only_cluster_freshness_passed')
        created_roles = {'postgres', 'public'}
        for db, contract in sorted(contracts.items()):
            repository = next((KIT / 'private/locked-source-git').glob('*-' + contract['version'] + '.git'))
            staging = output / 'ddl' / db
            for path, expected in contract['source_files_sha256'].items():
                raw = subprocess.check_output(['git', '--no-replace-objects', '--git-dir=' + str(repository), 'show', contract['version'] + ':' + path])
                if hashlib.sha256(raw).hexdigest() != expected: raise ValueError('Locked DDL source bytes changed')
                role_names = re.findall(r'\b(?:OWNER\s+TO|GRANT[^;]+?\sTO)\s+([a-z_][a-z0-9_]*)\s*;', strip_comments(raw.decode()), re.I)
                for role in role_names:
                    role = role.lower()
                    if role not in created_roles:
                        command('role-' + role, [str(binaries / 'psql'), '-X', '-w', '-v', 'ON_ERROR_STOP=1', '--dbname=service=admin'], input=('CREATE ROLE \"' + role + '\" NOLOGIN;').encode())
                        created_roles.add(role)
                target = staging / path; target.parent.mkdir(mode=0o700, parents=True, exist_ok=True); target.write_bytes(raw)
            schemas = sorted({name.split('.')[0] for name in contract['tables']})
            command(db + '-create', [str(binaries / 'createdb'), '--maintenance-db=service=admin', db])
            setup = '\n'.join('CREATE SCHEMA "' + s + '";' for s in schemas)
            setup += '\nALTER DATABASE "' + db + '" SET search_path=' + ','.join('"' + s + '"' for s in schemas) + ',public;'
            command(db + '-schema', [str(binaries / 'psql'), '-X', '-w', '-v', 'ON_ERROR_STOP=1', '--dbname=service=' + db], input=setup.encode())
            command(db + '-ddl', [str(binaries / 'psql'), '-X', '-w', '-v', 'ON_ERROR_STOP=1', '--dbname=service=' + db,
                                  '-f', str(staging / 'db_scripts' / db / 'ddl.sql')])
        report = group.verify()
        (output / 'collected-schema-report.json').write_bytes(report)
        checks.append('all_15_databases_and_206_source_table_contracts_verified')
        try: group.prove_fresh()
        except ValueError: checks.append('initialized_cluster_rejected_as_fresh')
        else: raise AssertionError('Existing databases incorrectly accepted as fresh')
        def sql(label, service_name, text):
            return command(label, [str(binaries / 'psql'), '-X', '-w', '-v', 'ON_ERROR_STOP=1', '--dbname=service=' + service_name], input=text.encode())
        # Independently derived source contracts must reject actual catalog drift.
        def constraint_drift(kind, label):
            database = next(db for db, c in sorted(contracts.items()) if any(r['kind'] == kind for rows in c['constraints'].values() for r in rows))
            collector = collectors[database]
            schemas = sorted({name.split('.')[0] for name in contracts[database]['tables']})
            selected = ','.join("'" + name + "'" for name in schemas)
            record = collector._query("SELECT json_build_object('table', n.nspname || '.' || c.relname, 'name', k.conname, 'definition', pg_get_constraintdef(k.oid)) FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE k.contype='" + kind + "' AND n.nspname IN (" + selected + ") ORDER BY n.nspname,c.relname,k.conname LIMIT 1;")
            table = '.'.join('"' + part.replace('"', '""') + '"' for part in record['table'].split('.'))
            name = '"' + record['name'].replace('"', '""') + '"'
            sql(label + '-drop', database, 'ALTER TABLE ' + table + ' DROP CONSTRAINT ' + name + ';')
            try: collector.verify_schema(contracts[database])
            except ValueError: checks.append(label + '_rejected')
            else: raise AssertionError('Actual missing constraint accepted')
            sql(label + '-restore', database, 'ALTER TABLE ' + table + ' ADD CONSTRAINT ' + name + ' ' + record['definition'] + ';')
            collector.verify_schema(contracts[database])
            if kind == 'f':
                sql(label + '-deferral', database, 'ALTER TABLE ' + table + ' ALTER CONSTRAINT ' + name + ' DEFERRABLE INITIALLY DEFERRED;')
                try: collector.verify_schema(contracts[database])
                except ValueError: checks.append('real_foreign_key_deferral_drift_rejected')
                else: raise AssertionError('Foreign key deferral drift accepted')
                sql(label + '-restore-deferral', database, 'ALTER TABLE ' + table + ' ALTER CONSTRAINT ' + name + ' NOT DEFERRABLE INITIALLY IMMEDIATE;')
                collector.verify_schema(contracts[database])
        for kind, label in [('p', 'real_primary_key_removal'), ('u', 'real_unique_key_removal'), ('f', 'real_foreign_key_removal')]:
            constraint_drift(kind, label)
        database = next(db for db,c in contracts.items() if any(c['check_constraints'].values()))
        collector=collectors[database]
        check=collector._query("SELECT json_build_object('table',n.nspname || '.' || c.relname,'name',k.conname,'definition',pg_get_constraintdef(k.oid)) FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE k.contype='c' AND n.nspname NOT IN ('pg_catalog','information_schema') ORDER BY k.oid LIMIT 1;")
        table='.'.join('"'+v.replace('"','""')+'"' for v in check['table'].split('.')); name='"'+check['name'].replace('"','""')+'"'
        sql('drop-check',database,'ALTER TABLE '+table+' DROP CONSTRAINT '+name+';')
        try: collector.verify_schema(contracts[database])
        except ValueError: checks.append('real_check_constraint_removal_rejected')
        else: raise AssertionError('Missing CHECK accepted')
        changed=check['definition'].replace("'YES'", "'MAYBE'")
        if changed==check['definition']: raise ValueError('Locked CHECK test fixture changed')
        sql('change-check',database,'ALTER TABLE '+table+' ADD CONSTRAINT '+name+' '+changed+';')
        try: collector.verify_schema(contracts[database])
        except ValueError: checks.append('real_check_constraint_value_drift_rejected')
        else: raise AssertionError('Changed CHECK accepted')
        sql('restore-check',database,'ALTER TABLE '+table+' DROP CONSTRAINT '+name+'; ALTER TABLE '+table+' ADD CONSTRAINT '+name+' '+check['definition']+';')
        collector.verify_schema(contracts[database])
        sql('inject-nullability-drift', 'mosip_kernel', 'ALTER TABLE kernel.uin ALTER COLUMN uin_status SET NOT NULL;')
        try: collectors['mosip_kernel'].verify_schema(contracts['mosip_kernel'])
        except ValueError: checks.append('real_catalog_nullability_drift_rejected')
        else: raise AssertionError('Actual column drift was not rejected')
        sql('restore-nullability', 'mosip_kernel', 'ALTER TABLE kernel.uin ALTER COLUMN uin_status DROP NOT NULL;')
        collectors['mosip_kernel'].verify_schema(contracts['mosip_kernel'])
        try: collectors['mosip_audit'].verify_schema(contracts['mosip_kernel'])
        except ValueError: checks.append('wrong_connected_database_rejected')
        else: raise AssertionError('Wrong database identity accepted')
        sql('data-fixture', 'admin', "CREATE SCHEMA kitcheck; CREATE TABLE kitcheck.seed(code text, name text); INSERT INTO kitcheck.seed VALUES ('eng','English'),('fra','Français'),('Z','Zulu'),('Å','Åland');")
        rows = [{'code': 'eng', 'name': 'English'}, {'code': 'fra', 'name': 'Français'}, {'code': 'Z', 'name': 'Zulu'}, {'code': 'Å', 'name': 'Åland'}]
        canonical = '\n'.join(sorted(json.dumps(r, ensure_ascii=False, separators=(',', ':')) for r in rows)).encode()
        data_contract = {'version': 'local-fixture', 'tables': {'kitcheck.seed': {'columns': ['code', 'name'],
                         'minimum_rows': 2, 'data_sha256': hashlib.sha256(canonical).hexdigest()}}}
        admin.verify(data_contract)
        checks.append('actual_sorted_json_unicode_data_fingerprint_verified')
        sql('data-corruption', 'admin', "UPDATE kitcheck.seed SET name='changed' WHERE code='eng';")
        try: admin.verify(data_contract)
        except ValueError: checks.append('actual_data_corruption_rejected')
        else: raise AssertionError('Corrupted data accepted')
        try: admin._query('DELETE FROM kitcheck.seed RETURNING code;')
        except RuntimeError: checks.append('collector_transaction_rejects_writes')
        else: raise AssertionError('Read-only transaction allowed a write')
        result = {'postgres_version': version, 'checks': checks, 'all_passed': True, 'database_count': 15,
                  'source_table_count': sum(len(c['tables']) for c in contracts.values()),
                  'source_check_constraint_count': sum(len(rows) for c in contracts.values() for rows in c['check_constraints'].values()),
                  'source_key_constraint_count': sum(len(rows) for c in contracts.values() for rows in c['constraints'].values()), 'tcp_listener_enabled': False,
                  'sql_ddl_executed_locally': True, 'upstream_deploy_shell_executed': False,
                  'cloud_operations_performed': False, 'production_runtime_accepted': False, 'apply_authorized': False}
    finally:
        try:
            if started: command('stop', [str(binaries / 'pg_ctl'), '-D', str(data), '-m', 'immediate', '-w', 'stop'])
        finally:
            os.environ.clear(); os.environ.update(original_env)
    result['local_server_stopped'] = True
    (output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__': main()

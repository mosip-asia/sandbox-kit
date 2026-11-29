"""Collect read-only PostgreSQL semantic evidence against reviewed source contracts.

No Job status or migration label substitutes for table/column/data assertions.
Contracts must be independently derived from the pinned initialization sources.
A matching projection proves the contract, not which migration process ran.
"""
import hashlib
import base64
import contextlib
import os
import json
import os
from pathlib import Path
import re

from reference_runtime import read_bound, next_read_phase


import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import reference_identity

def validate_contract(contract):
    if not isinstance(contract, dict) or set(contract) != {'version', 'tables'} or not isinstance(contract['version'], str) or not contract['version'].strip():
        raise ValueError('Independent source version and semantic table contract required')
    tables = contract['tables']
    if not isinstance(tables, dict) or not 1 <= len(tables) <= 256:
        raise ValueError('Bounded nonempty expected table inventory required')
    for name, row in tables.items():
        if not re.fullmatch('[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*', name) or not isinstance(row, dict) or set(row) != {'columns', 'minimum_rows', 'data_sha256'}:
            raise ValueError('Exact schema/table assertion required')
        if not isinstance(row['columns'], list) or not row['columns'] or len(set(row['columns'])) != len(row['columns']) or any(not isinstance(c, str) or not re.fullmatch('[a-z_][a-z0-9_]*', c) for c in row['columns']):
            raise ValueError('Explicit distinct semantic projection columns required')
        if type(row['minimum_rows']) is not int or row['minimum_rows'] < 0 or not isinstance(row['data_sha256'], str) or not re.fullmatch('[0-9a-f]{64}', row['data_sha256']):
            raise ValueError('Independent minimum rows and actual data fingerprint required')
    return contract


class PostgresCollector:
    def __init__(self, commands, service_file, service_sha256, service, command_prefix=None):
        if not re.fullmatch('[a-z][a-z0-9_-]{0,63}', service):
            raise ValueError('Explicit libpq service name required')
        self.commands, self.path, self.sha, self.service = commands, Path(service_file).absolute(), service_sha256, service
        self.sequence = 0
        self.command_prefix = list(command_prefix or [])
        self.phase_prefix = 'postgres-' + hashlib.sha256((str(self.path) + ':' + service).encode()).hexdigest()[:12]

    def _query(self, sql):
        read_bound(self.path, self.sha)
        # The reviewed libpq service file holds the connection and password.
        # Reject inherited libpq overrides and startup scripts; never place a
        # password in argv or emit selected data rows to command diagnostics.
        if os.environ.get('PGSERVICEFILE') != str(self.path) or any(k.startswith('PG') and k != 'PGSERVICEFILE' for k in os.environ):
            raise ValueError('Only the exact protected libpq service file may configure PostgreSQL')
        self.sequence += 1
        raw = self.commands.invoke(next_read_phase(self.commands, self.phase_prefix),
            self.command_prefix + ['psql', '-X', '-q', '-A', '-t', '-w', '--set=ON_ERROR_STOP=1', '--dbname=service=' + self.service],
            timeout=30, input=("BEGIN TRANSACTION READ ONLY;\nSET LOCAL statement_timeout = '15s';\n" + sql + '\nCOMMIT;\n').encode())
        if len(raw) > 1024 * 1024:
            raise ValueError('PostgreSQL semantic evidence exceeds bound')
        return json.loads(raw)

    def verify(self, contract):
        validate_contract(contract)
        actual = {}
        for name, expected in sorted(contract['tables'].items()):
            schema, table = name.split('.')
            projection = ','.join('"' + c + '"' for c in expected['columns'])
            # Identifiers are validated, quoted and never interpreted as SQL.
            sql = "SELECT json_build_object('rows', count(*), 'data_sha256', encode(sha256(convert_to(COALESCE(string_agg(row_to_json(r)::text, E'\\n' ORDER BY row_to_json(r)::text COLLATE \"C\"), ''), 'UTF8')), 'hex')) FROM (SELECT " + projection + ' FROM "' + schema + '"."' + table + '") r;'
            value = self._query(sql)
            if not isinstance(value, dict) or set(value) != {'rows', 'data_sha256'} or type(value['rows']) is not int or value['rows'] < expected['minimum_rows'] or value['data_sha256'] != expected['data_sha256']:
                raise ValueError('Actual PostgreSQL table/data differs from reviewed semantic contract')
            actual[name] = value
        raw_contract = json.dumps(contract, sort_keys=True, separators=(',', ':')).encode()
        return json.dumps({'status': 'verified', 'applied_version': contract['version'],
                           'evidence_type': 'semantic_contract_match', 'migration_history_attested': False,
                           'contract_sha256': hashlib.sha256(raw_contract).hexdigest(), 'tables': actual}, sort_keys=True).encode()

    def prove_fresh_cluster(self):
        """Require an actual default-only support PostgreSQL cluster.

        This check must run under the same environment operation guard as the
        immediately following initialization. It does not authorize a missing
        checkpoint to overwrite an existing application database.
        """
        value = self._query("SELECT json_build_object('connected_database', current_database(), 'databases', (SELECT json_agg(datname ORDER BY datname) FROM pg_database WHERE NOT datistemplate));")
        if value != {'connected_database': 'postgres', 'databases': ['postgres']}:
            raise ValueError('Support PostgreSQL is not an independently verified fresh cluster')
        return True

    def verify_schema(self, contract):
        required = {'database', 'version', 'repository', 'source_files_sha256', 'tables', 'scope', 'excluded'}
        if not isinstance(contract, dict) or set(contract) not in (required, required | {'constraints'}, required | {'constraints', 'check_constraints'}) or not re.fullmatch('[a-z_][a-z0-9_]*', contract['database']) or not re.fullmatch('[0-9a-f]{40}', contract['version']):
            raise ValueError('Exact independently derived source schema contract required')
        tables = contract['tables']
        if not isinstance(tables, dict) or not 1 <= len(tables) <= 1024:
            raise ValueError('Bounded nonempty source table inventory required')
        schemas = set()
        for name, columns in tables.items():
            if not re.fullmatch('[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*', name) or not isinstance(columns, list) or not columns:
                raise ValueError('Exact source table columns required')
            schemas.add(name.split('.')[0]); names = []
            for column in columns:
                if not isinstance(column, dict) or set(column) != {'name', 'type', 'nullable'} or not isinstance(column['name'], str) or not re.fullmatch('[a-z_][a-z0-9_]*', column['name']) or not isinstance(column['type'], str) or not column['type'] or type(column['nullable']) is not bool:
                    raise ValueError('Exact source column type and nullability required')
                names.append(column['name'])
            if len(set(names)) != len(names): raise ValueError('Duplicate expected source column')
        selected_schemas = ','.join("'" + name + "'" for name in sorted(schemas))
        sql = """SELECT json_build_object('database', current_database(), 'tables', COALESCE(jsonb_object_agg(t.name, t.columns), '{}'::jsonb))
FROM (SELECT n.nspname || '.' || c.relname AS name,
jsonb_agg(jsonb_build_object('name', a.attname, 'type', format_type(a.atttypid, a.atttypmod), 'nullable', NOT a.attnotnull) ORDER BY a.attnum) AS columns
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute a ON a.attrelid = c.oid
WHERE c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped AND n.nspname IN (""" + selected_schemas + ') GROUP BY n.nspname, c.relname) t;'
        actual = self._query(sql)
        if actual != {'database': contract['database'], 'tables': tables}:
            raise ValueError('Actual database/table/column/type/nullability differs from pinned DDL')
        check_count = self.verify_checks(contract['check_constraints'], tables, selected_schemas) if 'check_constraints' in contract else None
        constraint_count = self.verify_constraints(contract['constraints'], tables, selected_schemas) if 'constraints' in contract else None
        contract_sha = hashlib.sha256(json.dumps(contract, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        return json.dumps({'check_constraints_verified': check_count, 'constraints_verified': constraint_count, 'status': 'verified', 'applied_version': contract['version'],
                           'database': contract['database'], 'contract_sha256': contract_sha,
                           'evidence_type': 'source_ddl_column_contract_match', 'tables_verified': len(tables),
                           'migration_history_attested': False, 'data_contents_accepted': False}, sort_keys=True).encode()


    def verify_constraints(self, expected, tables, selected_schemas):
        if not isinstance(expected, dict) or set(expected) != set(tables):
            raise ValueError('Complete independently derived source constraint inventory required')
        fields = {'kind', 'columns', 'references', 'on_update', 'on_delete', 'match',
                  'deferrable', 'initially_deferred', 'validated', 'nulls_not_distinct'}
        for table, rows in expected.items():
            if not isinstance(rows, list): raise ValueError('Explicit per-table key inventory required')
            for row in rows:
                if not isinstance(row, dict) or set(row) != fields or row['kind'] not in ('p', 'u', 'f'):
                    raise ValueError('Exact key/relationship semantics required')
                if not isinstance(row['columns'], list) or not row['columns'] or len(set(row['columns'])) != len(row['columns']) or not set(row['columns']).issubset({c['name'] for c in tables[table]}):
                    raise ValueError('Distinct existing constraint columns required')
                if any(type(row[k]) is not bool for k in ['deferrable', 'initially_deferred', 'validated', 'nulls_not_distinct']) or row['on_update'] not in {'a','r','c','n','d'} or row['on_delete'] not in {'a','r','c','n','d'} or row['match'] not in {'s','f','p'}:
                    raise ValueError('Invalid source key behavior')
                ref = row['references']
                if row['kind'] == 'f':
                    if not isinstance(ref, dict) or set(ref) != {'table', 'columns'} or ref['table'] not in tables or not isinstance(ref['columns'], list) or len(ref['columns']) != len(row['columns']) or not set(ref['columns']).issubset({c['name'] for c in tables[ref['table']]}):
                        raise ValueError('Exact existing foreign-key destination required')
                elif ref is not None: raise ValueError('Only foreign keys have a destination')
        sql = """SELECT COALESCE(jsonb_object_agg(t.name, t.keys), '{}'::jsonb)
FROM (SELECT n.nspname || '.' || c.relname AS name,
COALESCE(jsonb_agg(jsonb_build_object(
'kind', k.contype, 'columns', ARRAY(SELECT a.attname FROM unnest(k.conkey) WITH ORDINALITY x(num, pos) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=x.num ORDER BY x.pos),
'references', CASE WHEN k.contype='f' THEN jsonb_build_object('table', rn.nspname || '.' || rc.relname,
'columns', ARRAY(SELECT a.attname FROM unnest(k.confkey) WITH ORDINALITY x(num, pos) JOIN pg_attribute a ON a.attrelid=rc.oid AND a.attnum=x.num ORDER BY x.pos)) ELSE NULL END,
'on_update', CASE WHEN k.contype='f' THEN k.confupdtype ELSE 'a' END,
'on_delete', CASE WHEN k.contype='f' THEN k.confdeltype ELSE 'a' END,
'match', CASE WHEN k.contype='f' THEN k.confmatchtype ELSE 's' END,
'deferrable', k.condeferrable, 'initially_deferred', k.condeferred, 'validated', k.convalidated,
'nulls_not_distinct', CASE WHEN k.contype IN ('p','u') THEN i.indnullsnotdistinct ELSE false END
)) FILTER (WHERE k.oid IS NOT NULL), '[]'::jsonb) AS keys
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
LEFT JOIN pg_constraint k ON k.conrelid=c.oid AND k.contype IN ('p','u','f')
LEFT JOIN pg_class rc ON rc.oid=k.confrelid LEFT JOIN pg_namespace rn ON rn.oid=rc.relnamespace
LEFT JOIN pg_index i ON i.indexrelid=k.conindid
WHERE c.relkind IN ('r','p') AND n.nspname IN (""" + selected_schemas + ') GROUP BY n.nspname,c.relname) t;'
        actual = self._query(sql)
        if not isinstance(actual, dict) or set(actual) != set(expected):
            raise ValueError('Actual constraint table inventory differs')
        canonical = lambda rows: sorted(json.dumps(row, sort_keys=True) for row in rows)
        if any(canonical(actual[name]) != canonical(rows) for name, rows in expected.items()):
            raise ValueError('Actual primary/unique/foreign-key semantics differ from pinned DDL')
        return sum(len(rows) for rows in expected.values())


    def verify_checks(self, expected, tables, selected_schemas):
        if not isinstance(expected, dict) or set(expected) != set(tables):
            raise ValueError('Complete independent CHECK inventory required')
        for table, rows in expected.items():
            if not isinstance(rows, list): raise ValueError('Explicit CHECK list required')
            for row in rows:
                if not isinstance(row, dict) or set(row) != {'column','values','validated','no_inherit'} or row['column'] not in {c['name'] for c in tables[table]} or row['validated'] is not True or row['no_inherit'] is not False:
                    raise ValueError('Exact source CHECK assertion required')
                if not isinstance(row['values'], list) or not row['values'] or len(set(row['values'])) != len(row['values']) or any(not isinstance(v,str) or not re.fullmatch('[A-Za-z0-9 _-]+',v) for v in row['values']):
                    raise ValueError('Bounded distinct CHECK values required')
        sql = """SELECT COALESCE(jsonb_object_agg(t.name,t.checks),'{}'::jsonb) FROM (
SELECT n.nspname || '.' || c.relname AS name, COALESCE(jsonb_agg(jsonb_build_object(
'definition',pg_get_constraintdef(k.oid),'validated',k.convalidated,'no_inherit',k.connoinherit))
FILTER (WHERE k.oid IS NOT NULL),'[]'::jsonb) AS checks
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
LEFT JOIN pg_constraint k ON k.conrelid=c.oid AND k.contype='c'
WHERE c.relkind IN ('r','p') AND n.nspname IN (""" + selected_schemas + ') GROUP BY n.nspname,c.relname) t;'
        actual = self._query(sql)
        if not isinstance(actual,dict) or set(actual)!=set(expected): raise ValueError('CHECK table inventory differs')
        projected = {}
        for table, rows in actual.items():
            projected[table] = []
            for row in rows:
                if not isinstance(row,dict) or set(row)!={'definition','validated','no_inherit'} or not isinstance(row['definition'],str):
                    raise ValueError('Exact actual CHECK catalog record required')
                values = re.findall(r"'(?:''|[^'])*'",row['definition'])
                tokens = row['definition']
                for index,value in enumerate(values): tokens=tokens.replace(value,'Q'+str(index),1)
                tokens=re.sub(r'::(?:text|character varying(?:\(\d+\))?|character(?:\(\d+\))?)(?:\[\])?', '', tokens)
                tokens=re.sub(r'[\s()"]','',tokens)
                match=re.fullmatch(r'CHECK([a-z_][a-z0-9_]*)=ANYARRAY\[(Q0(?:,Q[0-9]+)*)\]',tokens)
                if not match or match[2].split(',')!=['Q'+str(i) for i in range(len(values))]:
                    raise ValueError('Actual CHECK is outside reviewed membership semantics')
                projected[table].append({'column':match[1],'values':sorted(v[1:-1].replace("''", "'") for v in values),
                                         'validated':row['validated'],'no_inherit':row['no_inherit']})
        canonical=lambda rows:sorted(json.dumps(r,sort_keys=True) for r in rows)
        if any(canonical(projected[t])!=canonical(expected[t]) for t in expected):
            raise ValueError('Actual CHECK semantics differ from pinned DDL')
        return sum(len(rows) for rows in expected.values())


class SchemaSetCollector:
    """Bind the full independently derived packet and collect all locked databases."""
    def __init__(self, contracts_path, contracts_sha256, lock_path, lock_sha256, collectors, freshness_collector):
        self.contracts_path, self.contracts_sha = contracts_path, contracts_sha256
        self.lock_path, self.lock_sha = lock_path, lock_sha256
        self.collectors, self.freshness_collector = dict(collectors), freshness_collector
        self._load()

    def controller_binding(self):
        rows = [(str(Path(self.contracts_path).absolute()), self.contracts_sha),
                (str(Path(self.lock_path).absolute()), self.lock_sha)]
        services = {}
        for name, collector in [*sorted(self.collectors.items()), ('freshness', self.freshness_collector)]:
            rows.append((str(collector.path), collector.sha))
            services[name] = {'path': str(collector.path), 'sha256': collector.sha, 'service': collector.service}
        return {'kind': 'postgres-schema-set', 'services': services, 'bound_files': sorted(set(rows))}

    def preflight(self):
        self._load()
        for collector in [*self.collectors.values(), self.freshness_collector]:
            read_bound(collector.path, collector.sha)

    def _load(self):
        lock = json.loads(read_bound(self.lock_path, self.lock_sha, private=False))
        raw = read_bound(self.contracts_path, self.contracts_sha, private=False)
        if len(raw) > 4 * 1024 * 1024: raise ValueError('Oversized schema contract packet')
        packet = json.loads(raw)
        if set(packet) != {'schema_version', 'lock_sha256', 'contracts', 'runtime_accepted', 'source_scripts_executed'} or packet['schema_version'] != 1 or packet['lock_sha256'] != self.lock_sha or packet['runtime_accepted'] is not False or packet['source_scripts_executed'] is not False:
            raise ValueError('Schema packet differs from reviewed lock and source-only derivation')
        expected = {r['purpose'].split(':')[1]: r for r in lock['resolved_config_data_sources'] if r['purpose'].startswith('schema:') and r['status'] == 'resolved'}
        if len(expected) != 15 or set(packet['contracts']) != set(expected) or set(self.collectors) != set(expected):
            raise ValueError('All fifteen independent schema collectors and contracts required')
        for db, source in expected.items():
            contract = packet['contracts'][db]
            if not {'constraints','check_constraints'}.issubset(contract):
                raise ValueError('Full schema packets require independently derived key and CHECK inventories')
            if contract['database'] != db or contract['version'] != source['commit'] or contract['repository'] != source['repository'] or not contract['source_files_sha256']:
                raise ValueError('Schema contract differs from the independent locked source pin')
            if not isinstance(self.collectors[db], PostgresCollector):
                raise ValueError('Concrete PostgreSQL collectors required for every database')
        if not isinstance(self.freshness_collector, PostgresCollector):
            raise ValueError('Concrete support PostgreSQL freshness collector required')
        pins = {db: row['commit'] for db, row in sorted(expected.items())}
        self.version = hashlib.sha256(json.dumps(pins, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        return packet

    def prove_fresh(self):
        self._load()
        return self.freshness_collector.prove_fresh_cluster()

    def verify(self):
        packet = self._load(); reports = {}
        for db, contract in sorted(packet['contracts'].items()):
            raw = self.collectors[db].verify_schema(contract)
            report = json.loads(raw)
            if report['status'] != 'verified' or report['applied_version'] != contract['version']:
                raise ValueError('Collected database report differs from locked schema contract')
            reports[db] = {'report_sha256': hashlib.sha256(raw).hexdigest(), 'source_version': contract['version'],
                           'tables_verified': report['tables_verified'], 'constraints_verified': report['constraints_verified'], 'check_constraints_verified': report['check_constraints_verified']}
        return json.dumps({'status': 'verified', 'applied_version': self.version,
                           'contract_packet_sha256': self.contracts_sha, 'databases': reports,
                           'data_contents_accepted': False, 'migration_history_attested': False}, sort_keys=True).encode()


def postgres_reader_resources():
    return {'requests': {'cpu': '25m', 'memory': '64Mi'},
            'limits': {'cpu': '250m', 'memory': '256Mi'}}


class ClusterPostgresClient:
    """Temporary SQL reader on the same private network as the initializer Jobs."""
    def __init__(self, kubernetes, commands, service_file, service_sha256, lock):
        self.kube, self.commands = kubernetes, commands
        self.service_file, self.service_sha = service_file, service_sha256
        rows = [r for r in lock['reference_image_manifests']
                if r['image'] == 'docker.io/mosipid/postgresql:14.2.0-debian-10-r70']
        if len(rows) != 1 or rows[0].get('status') != 'manifest_resolved':
            raise ValueError('Locked foundation PostgreSQL client image required')
        self.image = rows[0]['registry'] + '/' + rows[0]['repository'] + '@' + rows[0]['linux_amd64_digest']
        self.session_phase = next_read_phase(commands, 'postgres-client')
        # The run is part of the name: every runner uses the same work path, and a reader left by a lost run must not block the next one.
        run = os.environ.get('GITHUB_RUN_ID', '') + '.' + os.environ.get('GITHUB_RUN_ATTEMPT', '')
        self.name = 'kit-pg-read-' + hashlib.sha256((str(commands.work)+self.session_phase+run).encode()).hexdigest()[:12]
        self.namespace = 'kube-system'
        record = kubernetes.kubeconfigs['main']
        self.prefix = [kubernetes.kubectl, '--kubeconfig=' + record['path'], '--request-timeout=30s',
                       'exec', '-i', self.name, '-n', self.namespace, '--']

    @contextlib.contextmanager
    def session(self):
        raw = read_bound(self.service_file, self.service_sha)
        metadata = {'name': self.name, 'namespace': self.namespace,
                    'labels': {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': reference_identity()['label']}}
        secret = {'apiVersion': 'v1', 'kind': 'Secret', 'metadata': metadata, 'type': 'Opaque',
                  'data': {'services.conf': base64.b64encode(raw).decode()}}
        pod = {'apiVersion': 'v1', 'kind': 'Pod', 'metadata': metadata,
               'spec': {'restartPolicy': 'Never', 'automountServiceAccountToken': False,
                        'securityContext': {'runAsUser': 1001, 'runAsGroup': 1001, 'runAsNonRoot': True, 'fsGroup': 1001},
                        'tolerations': [{'operator': 'Exists'}],
                        'containers': [{'name': 'reader', 'image': self.image, 'command': ['/bin/sh', '-ec', 'sleep 21600'],
                                        'env': [{'name': 'PGSERVICEFILE', 'value': '/etc/kit-postgres/services.conf'}],
                                        'resources': postgres_reader_resources(),
                                        'volumeMounts': [{'name': 'services', 'mountPath': '/etc/kit-postgres', 'readOnly': True}]}],
                        'volumes': [{'name': 'services', 'secret': {'secretName': self.name, 'defaultMode': 288}}]}}
        created = []
        try:
            for kind, obj in [('secret', secret), ('pod', pod)]:
                path = self.commands.work / (self.name + '-' + kind + '.json')
                with open(path, 'x', opener=lambda p,f: os.open(p,f,0o600)) as stream: json.dump(obj, stream)
                self.kube.call('main', ['create', '-f', str(path)])
                uid = self.kube.obj('main', ['get', kind, self.name, '-n', self.namespace])['metadata']['uid']
                created.append((kind, uid))
            record = self.kube.kubeconfigs['main']
            read_bound(record['path'], record['sha256'])
            self.commands.invoke(self.session_phase+'-ready', [self.kube.kubectl, '--kubeconfig=' + record['path'],
                '-n', self.namespace, 'wait', '--for=condition=Ready', 'pod/' + self.name, '--timeout=300s'], timeout=330)
            yield
        finally:
            for kind, uid in reversed(created):
                current = self.kube.obj('main', ['get', kind, self.name, '-n', self.namespace])
                if current['metadata']['uid'] != uid:
                    raise ValueError('PostgreSQL reader identity changed; refusing cleanup')
                self.kube.call('main', ['delete', kind, self.name, '-n', self.namespace, '--wait=false'])

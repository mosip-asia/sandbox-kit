"""Concrete data/identity owners with protected fixture SQL/HTTPS responses.

No production values, AWS calls, Terraform execution or third-party Python
dependencies. The separate Linux rehearsal checks the exact data writer and SQL.
"""
import copy
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import types
import unittest
from unittest.mock import patch

import test_reference_controller as controller_fixture

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from reference_controller import (ProductionController, OperationJournal, MasterdataOwner, IdentityOwner, canonical, sha)
from reference_bootstrap import ReceiptPublisher, run_semantic_bootstrap
from reference_postgres import PostgresCollector
from reference_masterdata import MasterdataCollector, PARSERS, IMAGE, WRITER_SHA, ORDER_SHA
from reference_identity import IdentityCollector, CONSUMER, SOURCE_SHA
from reference_iam import IAMCollector, ORIGIN
from reference_collectors import KubernetesCollector
from rancher_http import LockedHTTP, EXPECTED
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from prepare_reference_masterdata_sources import seed_operations
from build_reference_masterdata_contract import source_default, empty_legacy_headers


class DataAdapters(unittest.TestCase):
    def setUp(self):
        self.c = controller_fixture.Controller('runTest'); self.c.setUp(); self.addCleanup(self.c.doCleanups)
        self.seeded, self.corrupt, self.invalid_audit, self.extra_table = False, False, False, False
        self.nonempty_unloaded, self.http_calls, self.extra_realm = False, [], False
        self.bad_secret, self.bad_role, self.bad_setting, self.bad_scope, self.bad_service = False, False, False, False, False
        self.bad_date_style, self.bad_time_zone = False, False
        self.commands = self.c.controller.owners['first'].plan.commands
        original = self.commands.run
        def run(argv, **kwargs):
            if argv[0] == 'psql':
                self.c.calls.append(argv); sql = kwargs['input'].decode()
                if "'date_style'" in sql:
                    result = {'date_style': 'ISO, YMD' if self.bad_date_style else 'ISO, MDY', 'time_zone': 'Asia/Bangkok' if self.bad_time_zone else 'UTC', 'client_override': False}
                elif 'json_object_agg(name,n)' in sql:
                    result = {name: row['rows'] if self.seeded else 0 for name, row in self.master['tables'].items()}
                    if self.nonempty_unloaded: result[sorted(self.master['tables'])[-1]] = 1
                elif 'string_agg(p,' in sql:
                    match = re.search(r'FROM "([a-z_]+)"\."([a-z_]+)"', sql); name = '.'.join(match.groups())
                    row = self.master['baseline' if 'masterdata-baseline' in sql and not self.seeded else 'tables'][name]
                    result = {'rows': row['rows'], 'data_sha256': '0' * 64 if self.corrupt else row['data_sha256'], 'invalid_audit_rows': 1 if self.invalid_audit and row.get('loaded', False) else 0}
                    if self.nonempty_unloaded and name == sorted(self.master['tables'])[-1]: result['rows'] = 1
                elif "'tables',COALESCE(json_agg" in sql:
                    result = {'database': 'mosip_master', 'tables': sorted(self.schema['tables']) + (['public.unknown'] if self.extra_table else [])}
                elif 'pg_constraint' in sql:
                    result = {name: [] for name in self.schema['tables']}
                else:
                    result = {'database': 'mosip_master', 'tables': self.schema['tables']}
                return types.SimpleNamespace(returncode=0, stdout=canonical(result), stderr=b'')
            if argv[0] == 'kubectl' and 'service' in argv:
                self.c.calls.append(argv)
                result = {'metadata': {'name': 'keycloak', 'namespace': 'keycloak', 'uid': 'wrong' if self.bad_service else 'fixture-service-uid'}}
                return types.SimpleNamespace(returncode=0, stdout=canonical(result), stderr=b'')
            if argv[0] == 'terraform' and 'apply' in argv and Path(argv[-1]).read_bytes() == b'first': self.seeded = True
            return original(argv, **kwargs)
        self.commands.run = run
        self.service = self.c.put('master.services', b'fixture-service-only')
        self.token = self.c.put('iam.token', b'fixture-runtime-token-only')
        self.http_record = self.make_http_record()
        self.lock_value = {'resolved_config_data_sources': [
            {'purpose': 'masterdata-loader', 'status': 'resolved', 'commit': '1' * 40, 'repository': 'https://github.com/mosip/fixture-data'},
            {'purpose': 'schema:mosip_master', 'status': 'resolved', 'commit': '2' * 40, 'repository': 'https://github.com/mosip/fixture-schema'}],
            'reference_image_manifests': [{'repository': 'mosipid/masterdata-loader', 'linux_amd64_digest': IMAGE},
                                          {'repository': 'mosipid/keycloak-init', 'linux_amd64_digest': CONSUMER}],
            'charts': [{'chart': 'keycloak-init', 'sha256': 'a' * 64}],
            'observation_bootstrap': {'http_artifacts_sha256': self.http_record['sha256']},
            'external_bootstrap': {'source_manifest_sha256': sha((KIT / 'terraform/upstream/infra-external/source-manifest.json').read_bytes())}}
        old_lock_sha = self.c.lock['sha256']
        self.lock = self.c.put('lock.json', canonical(self.lock_value))
        self.c.lock = self.lock; self.c.binding['lock_sha256'] = self.lock['sha256']
        for review in self.c.plan_reviews.values():
            for row in review['bound_files']:
                if row['sha256'] == old_lock_sha: row['sha256'] = self.lock['sha256']
        names = ['table_' + chr(97 + i // 26) + chr(97 + i % 26) for i in range(63)]
        self.schema = {'database': 'mosip_master', 'version': '2' * 40, 'repository': 'https://github.com/mosip/fixture-schema',
            'source_files_sha256': {'ddl.sql': 'd' * 64}, 'tables': {}, 'constraints': {}, 'check_constraints': {}, 'scope': 'fixture', 'excluded': []}
        for name in names:
            table = 'master.' + name
            self.schema['tables'][table] = [{'name': 'id', 'type': 'text', 'nullable': False}, {'name': 'cr_by', 'type': 'character varying(256)', 'nullable': False},
                                            {'name': 'cr_dtimes', 'type': 'timestamp without time zone', 'nullable': False},
                                            {'name': 'is_deleted', 'type': 'boolean', 'nullable': True}]
            self.schema['constraints'][table] = []; self.schema['check_constraints'][table] = []
        self.schema_record = self.c.put('master-schema.json', canonical({'schema_version': 1, 'lock_sha256': self.lock['sha256'],
            'contracts': {'mosip_master': self.schema}, 'runtime_accepted': False, 'source_scripts_executed': False}))
        source = {'data_source': {'commit': '1' * 40, 'repository': 'https://github.com/mosip/fixture-data'},
            'schema_source': {'commit': '2' * 40, 'repository': 'https://github.com/mosip/fixture-schema'},
            'consumer_digest': IMAGE, 'writer_sha256': WRITER_SHA, 'table_order_sha256': ORDER_SHA,
            'schema_packet_sha256': self.schema_record['sha256'], 'files_sha256': {n + '.xlsx': 'e' * 64 for n in names[:37]},
            'seed_files_sha256': {'db_scripts/mosip_master/dml.sql': 'f' * 64,
                **{'db_scripts/mosip_master/dml/master-' + name + '.csv': 'f' * 64 for name in names[:15]}},
            'seed_dynamic_columns': {'master.' + name: ['cr_dtimes'] for name in names[:15]},
            'workbook_dynamic_columns': {'master.' + name: ['cr_dtimes'] for name in names[:37]}}
        self.master = {'schema_version': 1, 'source': source, 'parser_versions': PARSERS, 'runtime_accepted': False, 'baseline': {}, 'tables': {}}
        for i, name in enumerate(names):
            self.master['baseline']['master.' + name] = {'columns': ['id', 'cr_by', 'is_deleted'] if i < 15 else ['id', 'cr_by', 'cr_dtimes', 'is_deleted'], 'rows': 0, 'data_sha256': sha(b''), 'dynamic_time_columns': ['cr_dtimes'] if i < 15 else []}
            self.master['tables']['master.' + name] = {'columns': ['id', 'cr_by', 'is_deleted'] if i < 37 else ['id', 'cr_by', 'cr_dtimes', 'is_deleted'], 'loaded': i < 37,
                'dynamic_time_columns': ['cr_dtimes'] if i < 37 else [], 'rows': 1 if i < 37 else 0, 'data_sha256': sha(b'["fixture", "admin"]') if i < 37 else sha(b'')}
        self.master['version'] = sha(canonical(self.master))
        self.master_record = self.c.put('masterdata-contract.json', canonical(self.master))
        self.window = {'seed_not_before': (self.c.now - datetime.timedelta(minutes=10)).isoformat(), 'seed_not_after': self.c.now.isoformat(), 'not_before': self.c.now.isoformat(), 'not_after': (self.c.expiry - datetime.timedelta(minutes=5)).isoformat()}
        self.master_collector = MasterdataCollector(PostgresCollector(self.commands, self.service['path'], self.service['sha256'], 'master'),
            self.master_record, self.schema_record, self.lock, self.window)
        self.names = ['client_' + chr(97 + i) for i in range(26)] + ['client_za', 'client_zb']
        self.secrets = {name + '_secret': 'fixture-secret-' + name + '-' + 'x' * 40 for name in self.names}
        self.credentials = self.c.put('external-credentials.json', canonical({'keycloak_client_secrets': self.secrets}))
        clients = {name: {'service_account_roles': ['READ'], 'forbidden_service_account_roles': [], 'mappers': [],
            'secret_reference': name + '_secret', 'settings': {'serviceAccountsEnabled': True, 'publicClient': False},
            'default_client_scopes': ['scope'] if i == 0 else [],
            'service_account_client_roles': {'realm-management': ['view-users']} if i == 0 else {}} for i, name in enumerate(self.names)}
        self.iam_contract = {'schema_version': 1, 'version': 'a' * 64, 'consumer_digest': CONSUMER,
            'consumer_source_sha256': SOURCE_SHA, 'retained_secret_names': sorted(self.secrets), 'realms': {'mosip': {
                'enabled': True, 'realm_settings': {'realm': 'mosip', 'enabled': True, 'accessTokenLifespan': 86400},
                'roles': ['READ'], 'client_scopes': ['scope'], 'scope_settings': {'scope': {'protocol': 'openid-connect', 'attributes': {'include.in.token.scope': 'true'}}},
                'clients': clients}}, 'runtime_accepted': False}
        manifest_sha = self.lock_value['external_bootstrap']['source_manifest_sha256']
        dsf_sha = sha((KIT / 'terraform/upstream/infra-external/Helmsman/dsf/mosip-platform-java21/external-dsf.yaml').read_bytes())
        self.iam_contract['effective_values_source'] = {'manifest_sha256': manifest_sha, 'dsf_sha256': dsf_sha}
        self.iam_record = self.c.put('iam-contract.json', canonical(self.iam_contract))
        outer = self
        class Session:
            def request(self, method, url, **kwargs): return outer.http_request(method, url, **kwargs)
        http = LockedHTTP(types.SimpleNamespace(Session=Session), allowed_hosts={'iam.sandboxkit.sandbox.fixture.invalid'})
        self.identity_collector = IdentityCollector(IAMCollector(http, self.commands, self.token['path'], self.token['sha256']),
            KubernetesCollector(self.commands, 'kubectl', self.c.kubeconfigs), self.iam_record, self.lock, self.credentials,
            {'cluster_uid': 'fixture-main-uid', 'namespace': 'keycloak', 'service': 'keycloak', 'service_uid': 'fixture-service-uid'},
            {'record': self.http_record, 'artifacts': str(self.c.files)})

    def make_http_record(self):
        wheels = []
        for name, version in EXPECTED.items():
            raw = ('fixture-wheel-only-' + name).encode(); digest = sha(raw)
            self.c.put(digest + '.whl', raw)
            wheels.append({'name': name, 'version': version, 'sha256': digest})
        return self.c.put('http-artifacts.json', canonical({'wheels': wheels}))

    def http_request(self, method, url, **kwargs):
        self.http_calls.append((method, url, kwargs))
        self.assertEqual(method, 'GET'); self.assertTrue(kwargs['verify']); self.assertFalse(kwargs['allow_redirects']); self.assertEqual(kwargs['timeout'], 30)
        path = url.removeprefix(ORIGIN + '/auth/admin/')
        status = 200
        if path == 'realms?briefRepresentation=true':
            value = [{'realm': 'master'}] + ([{'realm': 'mosip'}] if self.seeded else []) + ([{'realm': 'other'}] if self.extra_realm else [])
        elif path == 'realms/master': value = {'realm': 'master', 'enabled': True}
        elif path == 'realms/mosip':
            if not self.seeded: status, value = 404, {'error': 'Realm not found'}
            else: value = {'realm': 'mosip', 'enabled': True, 'accessTokenLifespan': 1 if self.bad_setting else 86400}
        elif path.endswith('/roles?first=0&max=1000'): value = [] if self.bad_role else [{'name': 'READ'}]
        elif path.endswith('/client-scopes'): value = [{'name': 'scope', 'protocol': 'openid-connect', 'attributes': {'include.in.token.scope': 'false' if self.bad_scope else 'true'}}]
        elif path.endswith('/clients?first=0&max=1000'): value = [{'id': name, 'clientId': name} for name in self.names + ['realm-management']]
        elif '/role-mappings/clients/' in path: value = [] if self.bad_role else [{'name': 'view-users'}]
        elif path.endswith('/role-mappings/realm'): value = [] if self.bad_role else [{'name': 'READ'}]
        elif path.endswith('/service-account-user'): value = {'id': 'service-account-fixture'}
        elif path.endswith('/default-client-scopes'): value = [] if self.bad_scope else [{'name': 'scope'}]
        elif path.endswith('/client-secret'):
            name = path.split('/')[-2]; value = {'type': 'secret', 'value': 'rotated' if self.bad_secret else self.secrets[name + '_secret']}
        else:
            name = path.split('/')[-1]; value = {'id': name, 'clientId': name, 'enabled': True, 'serviceAccountsEnabled': True, 'publicClient': False, 'protocolMappers': []}
        return types.SimpleNamespace(status_code=status, content=canonical(value), json=lambda: value)

    def make_controller(self, owner_type, collector):
        self.c.plans['first']['resource_changes'][0]['change']['after']['name'] = owner_type.release_name
        record = self.c.put('first-plan_json', canonical(self.c.plans['first']))
        saved = self.c.controller.owners['first'].plan
        saved.review['plan_json_sha256'] = record['sha256']
        for path, digest in collector.controller_binding()['bound_files']:
            saved.review['bound_files'].append({'path': path, 'sha256': digest, 'private': Path(path).is_relative_to(self.c.files)})
        receipts = self.c.root / (owner_type.kind + '-receipts'); receipts.mkdir(mode=0o700)
        publications = self.c.root / (owner_type.kind + '-publications'); publications.mkdir(mode=0o700)
        expected = {'first.json': {'version': collector.version, 'inputs_sha256': saved.review['tfvars_sha256']}}
        store = self.c.controller.journal.store
        publisher = ReceiptPublisher(receipts, publications, self.c.binding, expected, store)
        owner = owner_type(saved, collector, publisher, receipts / 'first.json', saved.review['allowed_addresses'])
        owners = {**self.c.controller.owners, 'first': owner}
        review = copy.deepcopy(self.c.review); review['binding'] = self.c.binding; review['lock'] = self.lock
        for row in review['owners']: row['identity_sha256'] = sha(canonical(owners[row['name']].identity))
        disposal = self.c.controller.disposal
        review['disposal_sha256'] = sha(canonical({'terraform_root': str(self.c.root), 'review': disposal.review}))
        record = self.c.put('adapter-controller-review.json', canonical(review))
        directory = self.c.root / (owner_type.kind + '-journal'); directory.mkdir(mode=0o700)
        journal = OperationJournal(store, directory, self.c.binding, record['sha256'], list(owners))
        return ProductionController(record['path'], record['sha256'], owners, disposal, journal)

    def test_masterdata_freshness_rejects_any_existing_or_unknown_cascade_target(self):
        with patch.dict(os.environ, PGSERVICEFILE=self.service['path']):
            self.assertTrue(self.master_collector.prove_fresh())
            self.nonempty_unloaded = True
            with self.assertRaises(ValueError): self.master_collector.prove_fresh()
            self.nonempty_unloaded, self.extra_table = False, True
            with self.assertRaises(ValueError): self.master_collector.prove_fresh()

    def test_masterdata_content_and_audit_drift_are_rejected(self):
        self.seeded = True
        with patch.dict(os.environ, PGSERVICEFILE=self.service['path']):
            self.assertEqual(json.loads(self.master_collector.verify())['status'], 'verified')
            self.corrupt = True
            with self.assertRaises(ValueError): self.master_collector.verify()
            self.corrupt, self.invalid_audit = False, True
            with self.assertRaises(ValueError): self.master_collector.verify()

    def sql_of_verify(self, window):
        """The audit-window literals the verification sends for each loaded table."""
        self.seeded = True
        self.master_collector.window = window
        seen, inner = [], self.commands.run
        def spy(argv, **kwargs):
            if argv[0] == 'psql':
                seen.append(kwargs['input'].decode())
            return inner(argv, **kwargs)
        self.commands.run = spy
        try:
            with patch.dict(os.environ, PGSERVICEFILE=self.service['path']):
                self.master_collector.verify()
        finally:
            self.commands.run = inner
        return [sql for sql in seen if "cr_by IS DISTINCT FROM 'admin'" in sql]

    def test_a_recovery_bounds_the_loaded_tables_by_the_record_start_and_nothing_else(self):
        """Found offline (24 Nov): a recovery review is issued after the rows were loaded, so its own window (it starts now) cannot contain them."""
        def naive(value): return datetime.datetime.fromisoformat(value).astimezone(datetime.timezone.utc).replace(tzinfo=None).isoformat()
        plain = self.sql_of_verify(dict(self.window))
        self.assertEqual(len(plain), 37)
        self.assertTrue(all("\"cr_dtimes\" < TIMESTAMP '" + naive(self.window['not_before']) + "'" in sql for sql in plain))
        earlier = (self.c.now - datetime.timedelta(hours=9)).isoformat()
        wide = self.sql_of_verify(dict(self.window, loaded_not_before=earlier))
        self.assertEqual(len(wide), 37)
        self.assertTrue(all("\"cr_dtimes\" < TIMESTAMP '" + naive(earlier) + "'" in sql for sql in wide))
        self.assertTrue(all("\"cr_dtimes\" > TIMESTAMP '" + naive(self.window['not_after']) + "'" in sql for sql in wide))      # the upper bound is unchanged

    def test_the_loaded_bound_is_validated(self):
        base = dict(self.window)
        bad = {'after the review window': (self.c.now + datetime.timedelta(minutes=1)).isoformat(), 'no zone': '2026-11-24T01:58:18',
               'more than three days before': (self.c.now - datetime.timedelta(days=4)).isoformat()}
        for name, value in bad.items():
            with self.subTest(name):
                self.master_collector.window = dict(base, loaded_not_before=value)
                with self.assertRaises(ValueError):
                    self.master_collector.preflight()
        self.master_collector.window = dict(base, loaded_not_before=(self.c.now - datetime.timedelta(hours=9)).isoformat())
        self.master_collector.preflight()
        self.master_collector.window = dict(base, unknown_bound=base['not_before'])
        with self.assertRaisesRegex(ValueError, 'Separate retained'):
            self.master_collector.preflight()

    def test_fresh_initialization_never_uses_the_loaded_bound(self):
        self.master_collector.window = dict(self.window, loaded_not_before=(self.c.now - datetime.timedelta(hours=9)).isoformat())
        with patch.dict(os.environ, PGSERVICEFILE=self.service['path']):
            self.assertTrue(self.master_collector.prove_fresh())              # the bounded window check still guards a first initialization

    def test_source_workbook_date_interpretation_is_checked_before_truncation(self):
        self.bad_date_style = True
        with patch.dict(os.environ, PGSERVICEFILE=self.service['path']), self.assertRaises(ValueError):
            self.master_collector.prove_fresh()
        self.assertNotIn('apply-first', self.c.events)

    def test_masterdata_owner_runs_actual_controller_receipts_and_disposal(self):
        controller = self.make_controller(MasterdataOwner, self.master_collector)
        with patch.dict(os.environ, PGSERVICEFILE=self.service['path']): result = controller.execute()
        self.assertFalse(result['runtime_accepted'])
        self.assertEqual(self.c.events.count('apply-first'), 1)
        self.assertEqual(self.c.events.count('apply-cleanup'), 1)
        self.assertIsNotNone(controller.journal.state['owners']['first']['checkpoint'])

    def test_identity_requires_missing_target_realm_and_exact_server(self):
        self.assertTrue(self.identity_collector.prove_fresh())
        self.seeded = True
        with self.assertRaises(ValueError): self.identity_collector.prove_fresh()
        self.seeded, self.extra_realm = False, True
        with self.assertRaises(ValueError): self.identity_collector.prove_fresh()
        self.extra_realm, self.bad_service = False, True
        count = len(self.http_calls)
        with self.assertRaises(ValueError): self.identity_collector.prove_fresh()
        self.assertEqual(count, len(self.http_calls))

    def test_identity_verifies_realm_policy_scope_assignments_roles_and_all_secrets(self):
        self.seeded = True
        report = self.identity_collector.verify()
        self.assertEqual(json.loads(report)['retained_client_secrets_verified'], 28)
        for value in self.secrets.values(): self.assertNotIn(value.encode(), report)
        for field in ('bad_setting', 'bad_scope', 'bad_role', 'bad_secret'):
            with self.subTest(field=field):
                setattr(self, field, True)
                with self.assertRaises(ValueError): self.identity_collector.verify()
                setattr(self, field, False)

    def test_identity_owner_runs_actual_controller_receipts_and_disposal(self):
        controller = self.make_controller(IdentityOwner, self.identity_collector)
        result = controller.execute()
        self.assertFalse(result['runtime_accepted'])
        self.assertEqual(self.c.events.count('apply-first'), 1)
        self.assertEqual(self.c.events.count('apply-cleanup'), 1)
        self.assertIsNotNone(controller.journal.state['owners']['first']['checkpoint'])

    def test_changed_tokens_and_credentials_fail_before_https(self):
        Path(self.token['path']).write_bytes(b'changed')
        with self.assertRaises(ValueError): self.identity_collector.prove_fresh()
        self.assertEqual(self.http_calls, [])

    def test_old_presence_only_contract_and_wrong_data_parser_are_rejected(self):
        value = copy.deepcopy(self.iam_contract); del value['realms']['mosip']['scope_settings']
        self.identity_collector.contract_record = self.c.put('iam-contract.json', canonical(value))
        with self.assertRaises(ValueError): self.identity_collector.preflight()
        value = copy.deepcopy(self.master); value['parser_versions'] = {**PARSERS, 'pandas': 'unreviewed'}
        self.master_collector.contract_record = self.c.put('masterdata-contract.json', canonical(value))
        with self.assertRaises(ValueError): self.master_collector.preflight()

    def test_noop_prior_initializer_is_allowed_but_never_reexecuted(self):
        address = 'module.previous.helm_release.postgres_init'
        self.c.plans['first']['resource_changes'].append({'mode': 'managed', 'address': address, 'type': 'helm_release',
            'change': {'actions': ['no-op'], 'before': {'name': 'postgres-init'}, 'after': {'name': 'postgres-init'}}})
        self.c.plan_reviews['first']['allowed_addresses'].append(address)
        controller = self.make_controller(IdentityOwner, self.identity_collector)
        controller.execute()
        owner = controller.owners['first']
        self.c.plans['first']['resource_changes'][0]['change']['actions'] = ['no-op']
        record = self.c.put('first-plan_json', canonical(self.c.plans['first']))
        owner.plan.review['plan_json_sha256'] = record['sha256']
        result = run_semantic_bootstrap(owner.plan, 'fresh-reapply-review', owner.receipt, owner.addresses, owner.collector, owner.publisher)
        self.assertFalse(result['initialized'])
        self.assertEqual(self.c.events.count('apply-first'), 1)
        self.assertTrue(any('show' in argv for argv in self.c.calls if argv[0] == 'terraform'))

    def test_omitted_defaulted_column_cannot_escape_final_content_check(self):
        value = copy.deepcopy(self.master)
        next(row for row in value['tables'].values() if row['loaded'])['columns'].remove('is_deleted')
        value['version'] = sha(canonical({k: v for k, v in value.items() if k != 'version'}))
        self.master_collector.contract_record = self.c.put('masterdata-contract.json', canonical(value))
        with self.assertRaisesRegex(ValueError, 'every source column'):
            self.master_collector.preflight()

    def test_source_defaults_are_literal_and_independent_of_live_catalog(self):
        column = {'name': 'is_deleted', 'type': 'boolean', 'nullable': True}
        self.assertIs(source_default('CREATE TABLE master.fixture(\n is_deleted boolean DEFAULT FALSE,\n);', column), False)
        self.assertIsNone(source_default('CREATE TABLE master.fixture(\n is_deleted boolean,\n);', column))
        for tail in ('boolean DEFAULT random()', 'boolean DEFAULT TRUE NOT NULL', 'integer DEFAULT FALSE'):
            with self.assertRaises(ValueError):
                source_default('CREATE TABLE master.fixture(\n is_deleted ' + tail + ',\n);', column)

    def test_database_timezone_is_checked_before_destructive_initialization(self):
        self.bad_time_zone = True
        with patch.dict(os.environ, PGSERVICEFILE=self.service['path']):
            with self.assertRaisesRegex(ValueError, 'MDY and UTC'):
                self.master_collector.prove_fresh()

    def test_schema_seed_window_and_timestamp_projection_are_separately_bound(self):
        self.master_collector.window.pop('seed_not_before')
        with self.assertRaisesRegex(ValueError, 'Separate retained'):
            self.master_collector.preflight()
        self.master_collector.window = dict(self.window)
        for field in ('seed_dynamic_columns', 'workbook_dynamic_columns'):
            value = copy.deepcopy(self.master)
            next(iter(value['source'][field].values())).append('cr_by')
            value['version'] = sha(canonical({k: v for k, v in value.items() if k != 'version'}))
            self.master_collector.contract_record = self.c.put('masterdata-contract.json', canonical(value))
            with self.assertRaisesRegex(ValueError, 'Only independently sourced timestamp'):
                self.master_collector.preflight()

    def test_empty_legacy_identity_headers_never_allow_actual_identity_cells(self):
        retired = ['email', 'mobile', 'uin']
        self.assertTrue(empty_legacy_headers('user_detail.xlsx', retired, 0))
        self.assertTrue(empty_legacy_headers('user_detail_h.xlsx', retired, 0))
        self.assertFalse(empty_legacy_headers('user_detail.xlsx', retired, 1))
        self.assertFalse(empty_legacy_headers('user_detail.xlsx', retired + ['unknown'], 0))
        self.assertFalse(empty_legacy_headers('other.xlsx', retired, 0))

    def test_seed_parser_rejects_extra_sql_and_mismatched_copy_owners(self):
        raw = '\\c mosip_master\n' + '\n'.join("TRUNCATE TABLE master.seed_" + chr(97+i) + " CASCADE;\n\\COPY master.seed_" + chr(97+i) + " (id,cr_by,cr_dtimes) FROM './dml/master-seed-" + chr(97+i) + ".csv' delimiter ',' HEADER csv;" for i in range(15))
        self.assertEqual(len(seed_operations(raw.encode())), 15)
        for changed in (raw + '\nDROP TABLE master.user_data;', raw.replace('\\COPY master.seed_a', '\\COPY master.other_owner', 1)):
            with self.assertRaises(ValueError): seed_operations(changed.encode())


if __name__ == '__main__': unittest.main()

"""IDA credential-path step tests. No Kubernetes, PostgreSQL or Terraform execution."""
import contextlib
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT/'scripts/operations'), str(KIT/'scripts/implementation')]
from ida_credential_path import IdaCredentialPath, SALT_ROWS
from esignet_operation import Operation
from reference_collectors import KubernetesCollector
from reference_release import ReleaseCollector
from kit_environments import reference

ROWS = [{'id': i, 'salt': 'S%03dsalt' % i} for i in range(SALT_ROWS)]


KEYS = {'IDA/PUBLIC_KEY': 1, 'PARTNER/mpartner-default-auth': 1}


class FakeDatabase:
    """ida/idrepo salt tables, IDA's CA certificate count and the kernel keymanager's IDA certificates."""
    def __init__(self, ida_rows, idrepo_rows, certificates=2, keys=None):
        self.tables = {'ida': list(ida_rows), 'idrepo': list(idrepo_rows)}
        self.certificates = certificates
        self.keys = dict(KEYS if keys is None else keys)

    def summary(self, schema):
        rows = self.tables[schema]
        import hashlib
        text = ','.join('%d:%s' % (r['id'], r['salt']) for r in sorted(rows, key=lambda r: r['id']))
        return {'count': len(rows), 'digest': hashlib.md5(text.encode()).hexdigest()}


class FakeCollector:
    def __init__(self, database, schema):
        self.database, self.schema = database, schema
        self.path, self.sha, self.service, self.command_prefix = Path('/dev/null'), 'f'*64, 'kit_ida_path_' + schema, []

    def _query(self, sql):
        if "json_build_object('rows'" in sql:
            return {'rows': self.database.tables['idrepo']}
        if 'ca_cert_store' in sql:
            return {'ida_ca_certificates': self.database.certificates}
        if 'keymgr.key_alias' in sql:
            assert self.schema == 'keymgr'
            return dict(self.database.keys)
        return self.database.summary(self.schema)


class Commands:
    def __init__(self, database):
        self.database, self.calls = database, []

    def invoke(self, phase, argv, timeout=None, input=None):
        self.calls.append(phase)
        text = input.decode()
        if 'not empty' not in text or 'LOCK TABLE ida.uin_hash_salt' not in text:
            raise AssertionError('Copy must be insert-only into a locked empty table')
        if self.database.tables['ida']:
            raise RuntimeError('ida.uin_hash_salt is not empty')
        self.database.tables['ida'] = list(self.database.tables['idrepo'])
        return json.dumps({'inserted': len(self.database.tables['idrepo'])}).encode()


def step(database):
    commands = Commands(database)
    path = IdaCredentialPath(types.SimpleNamespace(commands=commands))
    collectors = {'kit_ida_path_ida': FakeCollector(database, 'ida'), 'kit_ida_path_idrepo': FakeCollector(database, 'idrepo'),
                  'kit_ida_path_keymgr': FakeCollector(database, 'keymgr')}
    path.session = lambda: contextlib.nullcontext(collectors)
    return path, commands


class IdaCredentialPathTests(unittest.TestCase):
    def setUp(self):
        # The fake service file is not on disk; binding checks are covered by reference_runtime tests.
        patcher = patch('ida_credential_path.read_bound', return_value=b'')
        patcher.start(); self.addCleanup(patcher.stop)

    def test_empty_ida_table_is_seeded_once_and_verified(self):
        database = FakeDatabase([], ROWS)
        path, commands = step(database)
        result = path.ensure()
        self.assertEqual(result, {'salts_seeded': SALT_ROWS, 'ida_salts': SALT_ROWS, 'ida_ca_certificates': 2,
                                  'keymanager_ida_keys': KEYS, 'ida_module_rerun': None, 'verified': True})
        self.assertEqual(commands.calls, ['ida-credential-path-salt-copy'])
        # A retry observes the seeded table and never writes again.
        self.assertEqual(path.ensure()['salts_seeded'], 0)
        self.assertEqual(commands.calls, ['ida-credential-path-salt-copy'])

    def test_partial_or_different_ida_salts_are_never_overwritten(self):
        for ida in (ROWS[:10], [dict(r, salt='other') for r in ROWS]):
            path, commands = step(FakeDatabase(ida, ROWS))
            with self.assertRaisesRegex(ValueError, 'IDA credential path incomplete'):
                path.ensure()
            self.assertEqual(commands.calls, [])

    def test_absent_idrepo_salts_block_before_any_write(self):
        path, commands = step(FakeDatabase([], []))
        with self.assertRaisesRegex(ValueError, 'idrepo-saltgen'):
            path.ensure()
        self.assertEqual(commands.calls, [])

    def test_malformed_idrepo_salts_are_rejected(self):
        path, commands = step(FakeDatabase([], [dict(r, salt="x'; DROP") for r in ROWS]))
        with self.assertRaisesRegex(ValueError, 'expected 1000 generator rows'):
            path.ensure()
        self.assertEqual(commands.calls, [])

    def test_missing_ida_certificates_fail_verification(self):
        path, _ = step(FakeDatabase(ROWS, ROWS, certificates=0))
        with self.assertRaisesRegex(ValueError, 'onboarder ida module'):
            path.verify()
        path, _ = step(FakeDatabase([], ROWS))
        with self.assertRaisesRegex(ValueError, 'has 0 rows'):
            path.verify()
        path, commands = step(FakeDatabase(ROWS, ROWS))
        self.assertEqual(path.verify(), {'ida_salts': SALT_ROWS, 'ida_ca_certificates': 2, 'keymanager_ida_keys': KEYS, 'verified': True})
        self.assertEqual(commands.calls, [])

    def test_missing_keymanager_ida_certificates_fail_verification(self):
        for missing in ('PARTNER/mpartner-default-auth', 'IDA/PUBLIC_KEY'):
            path, _ = step(FakeDatabase(ROWS, ROWS, keys=dict(KEYS, **{missing: 0})))
            with self.assertRaisesRegex(ValueError, 'keymanager holds no ' + missing + ' certificate'):
                path.verify()

    def test_ida_module_reruns_once_only_when_its_keymanager_certificates_are_missing(self):
        database = FakeDatabase(ROWS, ROWS, keys=dict(KEYS, **{'PARTNER/mpartner-default-auth': 0}))
        path, _ = step(database)
        reruns = []
        def rerun():
            reruns.append(1); database.keys = dict(KEYS)
            return {'failures': 2, 'tail': ['root CA already exists']}
        result = path.ensure(rerun_ida_module=rerun)
        self.assertEqual(reruns, [1])
        self.assertEqual(result['keymanager_ida_keys'], KEYS)
        self.assertEqual(result['ida_module_rerun']['failures'], 2)
        self.assertIsNone(path.ensure(rerun_ida_module=rerun)['ida_module_rerun'])
        self.assertEqual(reruns, [1])

    def test_a_rerun_that_does_not_store_the_certificates_fails_with_its_output(self):
        path, _ = step(FakeDatabase(ROWS, ROWS, keys=dict(KEYS, **{'IDA/PUBLIC_KEY': 0})))
        with self.assertRaisesRegex(ValueError, 'IDA/PUBLIC_KEY.*ida module rerun: .*KER-PCM'):
            path.ensure(rerun_ida_module=lambda: {'failures': 1, 'tail': ['KER-PCM-001']})

    def test_keymanager_query_names_only_the_two_ida_certificates(self):
        from ida_credential_path import keys_query
        sql = keys_query()
        for app, ref in (('PARTNER', 'mpartner-default-auth'), ('IDA', 'PUBLIC_KEY')):
            self.assertIn("app_id='%s' AND ref_id='%s'" % (app, ref), sql)
        self.assertTrue(sql.startswith('SELECT json_build_object(') and sql.count(';') == 1)
        self.assertNotRegex(sql.upper(), r'\b(INSERT|UPDATE|DELETE|DROP)\b')


class OperationWiringTests(unittest.TestCase):
    def operation(self, phase, action):
        operation = Operation.__new__(Operation)
        operation.phase, operation.action = phase, action
        operation.config = {'workload_contract': {'path': 'fixture', 'sha256': 'f'*64}}
        operation.read = lambda *a, **k: b''
        operation.kube = object()
        operation.commands = types.SimpleNamespace(environment=reference()['id'])
        return operation

    def test_services_seeds_and_verify_phases_only_read(self):
        calls = []
        class Fake:
            def __init__(self, operation): pass
            def ensure(self, rerun_ida_module=None):
                calls.append('ensure')
                assert rerun_ida_module.__name__ == 'upload_ida_certificates'
                return {'verified': True}
            def verify(self): calls.append('verify'); return {'verified': True}
        with patch('ida_credential_path.IdaCredentialPath', Fake), patch('esignet_operation.ReleaseCollector') as release:
            services = self.operation('services', 'reapply')
            services.seed_ida_credential_path(); services.verify()
            self.assertEqual(calls, ['ensure', 'verify'])
            self.assertEqual(release.call_args.kwargs['convergence_seconds'], 300)
            self.assertEqual(set(services.ida_outcome()), {'ida_seeding', 'ida_credential_path'})
            calls.clear()
            final = self.operation('verify', 'verify')
            final.seed_ida_credential_path(); final.verify()
            self.assertEqual(calls, ['verify'])
            self.assertEqual(release.call_args.kwargs['convergence_seconds'], 1800)
            calls.clear()
            bootstrap = self.operation('bootstrap', 'deploy')
            bootstrap.seed_ida_credential_path(); bootstrap.verify()
            self.assertEqual(calls, [])


class SummaryTests(unittest.TestCase):
    def test_summary_shows_ida_outcomes(self):
        from run_summary import outcome
        value = {'action': 'reapply', 'verified': True,
                 'ida_seeding': {'salts_seeded': 1000, 'ida_salts': 1000, 'ida_ca_certificates': 2, 'verified': True},
                 'ida_credential_path': {'ida_salts': 1000, 'ida_ca_certificates': 2, 'verified': True, 'note': 'dropped'}}
        value['ida_seeding'].update(keymanager_ida_keys=dict(KEYS), ida_module_rerun={'failures': 1, 'tail': ['Uploading ida cert']})
        result = outcome(value)
        self.assertEqual(result['ida_seeding']['salts_seeded'], 1000)
        self.assertEqual(result['ida_seeding']['keymanager_ida_keys'], KEYS)
        self.assertEqual(result['ida_seeding']['ida_module_rerun'], {'failures': 1, 'tail': ['Uploading ida cert']})
        self.assertEqual(result['ida_credential_path'], {'ida_salts': 1000, 'ida_ca_certificates': 2, 'verified': True})


class ConvergenceBoundTests(unittest.TestCase):
    def test_wait_is_bounded(self):
        kube = KubernetesCollector.__new__(KubernetesCollector)
        with tempfile.TemporaryDirectory() as directory:
            for seconds in (0, 59, 1801, 300.0, '300'):
                with self.assertRaisesRegex(ValueError, 'Bounded workload convergence'):
                    ReleaseCollector(kube, Path(directory)/'missing.json', 'f'*64, convergence_seconds=seconds)


if __name__ == '__main__':
    unittest.main()


class SessionFiles(unittest.TestCase):
    def test_seeding_and_verification_in_one_run_use_distinct_service_files(self):
        import os
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            service = work/'pg.conf'; service.write_text('[admin]\nhost=h\nport=5433\nuser=postgres\npassword=p\n')
            commands = types.SimpleNamespace(work=work)
            op = types.SimpleNamespace(commands=commands, read=lambda record: b'', kube=None, lock=None,
                                       config={'postgres': {'service_file': {'path': str(service), 'sha256': 'f'*64}, 'admin_service': 'admin'}})
            seen = []
            with patch('ida_credential_path.PostgresCollector', lambda commands, path, sha, name, command_prefix=None: seen.append(path) or object()), \
                    patch.dict(os.environ, {}, clear=False):
                for key in [k for k in os.environ if k.startswith('PG')]: os.environ.pop(key)
                for _ in range(2):
                    with IdaCredentialPath(op).session():
                        pass
            self.assertEqual(len(set(seen)), 2)
            self.assertEqual(sorted(Path(p).name for p in set(seen)), ['ida-credential-path-services-1.conf', 'ida-credential-path-services-2.conf'])

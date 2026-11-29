"""Rehearse actual saved-plan, bundle and storage adapters without cloud commands."""
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from reference_bootstrap import ReceiptPublisher, run_saved_bootstrap, assert_bootstrap_reapply, restore_publication, run_schema_bootstrap
from reference_postgres import PostgresCollector, SchemaSetCollector
from reference_checkpoint_store import CheckpointStore
from reference_runtime import Commands, SavedPlan


class Bootstrap(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        for name in ['receipts', 'publications', 'commands', 'inputs']:
            (self.root / name).mkdir(mode=0o700)
        self.guard = patch.dict(os.environ, KIT_OPERATION_GUARD='environment/sandboxkit'); self.guard.start(); self.addCleanup(self.guard.stop)
        now = datetime.datetime(2026, 10, 20, tzinfo=datetime.timezone.utc)
        self.calls, self.objects, self.events = [], {}, []
        self.fail_upload = False
        self.address = 'module.external.module.postgres_init.helm_release.external'
        self.plan = {'resource_changes': [{'mode': 'managed', 'address': self.address, 'type': 'helm_release',
                     'change': {'actions': ['create'], 'before': None, 'after': {'name': 'postgres-init'}}}]}
        self.commands = Commands(self.root / 'commands', (now + datetime.timedelta(hours=1)).isoformat(),
                                 'sandboxkit', run=self.run_command, now=lambda: now)
        self.storage = {'profile': 'fixture-profile', 'region': 'ap-south-1', 'account_id': '123456789012',
            'bucket': 'reviewed-fixture-bucket', 'kms_key_arn': 'arn:aws:kms:ap-south-1:123456789012:key/fixture-key',
            'environment': 'sandboxkit', 'operation_id': 'fixture', 'retain_until': '2026-10-21T00:00:00Z',
            'prefix': 'environments/sandboxkit/checkpoints/fixture/'}
        self.store = CheckpointStore(self.commands, self.storage)
        self.review = {'approved': True, 'authorization_id': 'fixture-only', 'capacity_apply_allowed': False,
                       'bound_files': [], 'allowed_addresses': [self.address]}
        for label, raw in [('tfvars', b'{"fixture":"only"}'), ('plan', b'fixture-binary'), ('plan_json', json.dumps(self.plan).encode())]:
            path = self.root / 'inputs' / label; path.write_bytes(raw); path.chmod(0o600)
            self.review[label + '_path'] = str(path); self.review[label + '_sha256'] = hashlib.sha256(raw).hexdigest()
        self.review['bound_files'] = [{'path': self.review['tfvars_path'], 'sha256': self.review['tfvars_sha256'], 'private': True}]
        self.saved = SavedPlan(self.commands, self.root, self.review)
        self.binding = {'environment': 'sandboxkit', 'operation_id': 'fixture', 'source_sha256': 'a' * 64, 'lock_sha256': 'b' * 64}
        self.expected = {'schema.json': {'version': 'source-pin', 'inputs_sha256': self.review['tfvars_sha256']}}
        self.publisher = ReceiptPublisher(self.root / 'receipts', self.root / 'publications', self.binding, self.expected, self.store)

    def run_command(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[0] == 'psql':
            service = next(a for a in argv if a.startswith('--dbname=service=')).split('=')[-1]
            if service == 'admin': value = {'connected_database': 'postgres', 'databases': ['postgres']}
            else: value = {'database': service, 'tables': {'fixture.sample': [{'name': 'id', 'type': 'text', 'nullable': False}]}}
            if b'pg_constraint' in kwargs.get('input',b''): value={'fixture.sample': []}
            raw = json.dumps(value).encode()
        elif argv[0] == 'terraform':
            if 'show' in argv: raw = json.dumps(self.plan).encode()
            else: self.events.append('terraform-apply'); raw = b'fixture-apply'
        elif 'get-caller-identity' in argv:
            raw = json.dumps({'Account': self.storage['account_id']}).encode()
        elif 'put-object' in argv:
            if self.fail_upload: return types.SimpleNamespace(returncode=1, stdout=b'', stderr=b'fixture storage failure')
            key = argv[argv.index('--key') + 1]; body = Path(argv[argv.index('--body') + 1]).read_bytes()
            value = json.loads(body); status = json.loads(base64.b64decode(value['receipts']['schema.json']['content']))['status']
            self.events.append('upload-' + status)
            self.objects[key] = body
            raw = json.dumps({'VersionId': 'v-' + str(len(self.objects)), 'ChecksumSHA256': base64.b64encode(hashlib.sha256(body).digest()).decode()}).encode()
        elif 'get-object' in argv:
            key = argv[argv.index('--key') + 1]
            Path(argv[-1]).write_bytes(self.objects[key]); raw = b'{}'
        else:
            key = argv[argv.index('--key') + 1]; body = self.objects[key]
            raw = json.dumps({'VersionId': argv[argv.index('--version-id') + 1], 'ChecksumSHA256': base64.b64encode(hashlib.sha256(body).digest()).decode(),
                'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': self.storage['kms_key_arn'],
                'Metadata': {'sha256': hashlib.sha256(body).hexdigest()}, 'ObjectLockMode': 'COMPLIANCE',
                'ObjectLockRetainUntilDate': self.storage['retain_until'], 'ContentLength': len(body)}).encode()
        return types.SimpleNamespace(returncode=0, stdout=raw, stderr=b'')

    def execute(self, fresh=lambda: True):
        return run_saved_bootstrap(self.saved, 'schema-apply', self.root / 'receipts/schema.json',
            'sandboxkit', 'source-pin', self.review['tfvars_sha256'], [self.address], fresh,
            lambda: b'{"status":"verified","applied_version":"source-pin"}', self.publisher)

    def test_actual_adapters_publish_started_then_apply_then_verified(self):
        result = self.execute()
        self.assertTrue(result['initialized'])
        self.assertEqual(self.events, ['upload-started', 'terraform-apply', 'upload-verified'])
        self.assertEqual(len(list((self.root / 'publications').glob('*.publication'))), 2)
        self.plan['resource_changes'][0]['change']['actions'] = ['no-op']
        raw = json.dumps(self.plan).encode(); Path(self.review['plan_json_path']).write_bytes(raw)
        self.review['plan_json_sha256'] = hashlib.sha256(raw).hexdigest()
        result = self.execute(fresh=lambda: False)
        self.assertFalse(result['initialized'])
        self.assertEqual(self.events.count('terraform-apply'), 1)
        self.assertEqual(self.events.count('upload-verified'), 1)

    def test_retained_publication_restores_exact_stage_on_fresh_runner_directory(self):
        self.execute()
        publications = list((self.root / 'publications').glob('*.publication'))
        for number, publication in enumerate(publications):
            digest = hashlib.sha256(publication.read_bytes()).hexdigest()
            expected = {**self.expected, 'future.json': {'version': 'future-pin', 'inputs_sha256': 'c' * 64}}
            result = restore_publication(publication, digest, self.root / ('restored-' + str(number)),
                self.root / ('download-' + str(number)), self.binding, expected, self.store)
            self.assertEqual(result['pending_receipts'], ['future.json'])
            self.assertFalse(result['runtime_accepted'])
            restored = json.loads((self.root / ('restored-' + str(number)) / 'schema.json').read_bytes())
            self.assertIn(restored['status'], ['started', 'verified'])
        calls = len(self.calls)
        with self.assertRaises(ValueError):
            restore_publication(publications[0], 'd' * 64, self.root / 'bad-restore', self.root / 'bad-download',
                                self.binding, self.expected, self.store)
        self.assertEqual(len(self.calls), calls)

    def test_concrete_schema_set_drives_saved_plan_and_checkpoint_path(self):
        service = self.root / 'inputs/services'; service.write_bytes(b'fixture-only-services'); service.chmod(0o600)
        service_sha = hashlib.sha256(service.read_bytes()).hexdigest()
        sources, contracts, collectors = [], {}, {}
        for index in range(15):
            db = 'mosip_fixture' + str(index); pin = format(index + 1, '040x')
            sources.append({'purpose': 'schema:' + db, 'status': 'resolved', 'commit': pin, 'repository': 'fixture://source'})
            contracts[db] = {'database': db, 'version': pin, 'repository': 'fixture://source',
                'constraints': {'fixture.sample': []}, 'check_constraints': {'fixture.sample': []},
                    'source_files_sha256': {'ddl.sql': 'a' * 64}, 'scope': 'fixture column contract', 'excluded': [],
                'tables': {'fixture.sample': [{'name': 'id', 'type': 'text', 'nullable': False}]}}
            collectors[db] = PostgresCollector(self.commands, service, service_sha, db)
        lock = self.root / 'inputs/lock'; lock.write_text(json.dumps({'resolved_config_data_sources': sources})); lock.chmod(0o600)
        lock_sha = hashlib.sha256(lock.read_bytes()).hexdigest()
        packet = self.root / 'inputs/contracts'; packet.write_text(json.dumps({'schema_version': 1, 'lock_sha256': lock_sha,
            'contracts': contracts, 'runtime_accepted': False, 'source_scripts_executed': False})); packet.chmod(0o600)
        packet_sha = hashlib.sha256(packet.read_bytes()).hexdigest()
        group = SchemaSetCollector(packet, packet_sha, lock, lock_sha, collectors,
                                  PostgresCollector(self.commands, service, service_sha, 'admin'))
        for path, sha in [(lock, lock_sha), (packet, packet_sha), (service, service_sha)]:
            self.review['bound_files'].append({'path': str(path), 'sha256': sha, 'private': True})
        self.publisher.expected['schema.json']['version'] = group.version
        with patch.dict(os.environ, PGSERVICEFILE=str(service)):
            result = run_schema_bootstrap(self.saved, 'schema-apply', self.root / 'receipts/schema.json',
                                          'sandboxkit', [self.address], group, self.publisher)
        self.assertTrue(result['initialized'])
        self.assertEqual(self.events, ['upload-started', 'terraform-apply', 'upload-verified'])
        self.assertEqual(sum(argv[0] == 'psql' for argv in self.calls), 46)
        self.plan['resource_changes'].append({'mode': 'managed', 'address': 'module.keycloak.helm_release.external',
            'type': 'helm_release', 'change': {'actions': ['create'], 'before': None, 'after': {'name': 'keycloak'}}})
        raw = json.dumps(self.plan).encode(); Path(self.review['plan_json_path']).write_bytes(raw)
        self.review['plan_json_sha256'] = hashlib.sha256(raw).hexdigest()
        calls = len(self.calls)
        with self.assertRaises(ValueError):
            run_schema_bootstrap(self.saved, 'bad-apply', self.root / 'receipts/schema.json',
                                 'sandboxkit', [self.address], group, self.publisher)
        self.assertEqual(calls, len(self.calls))

    def test_storage_failure_leaves_started_and_never_applies(self):
        self.fail_upload = True
        with self.assertRaises(RuntimeError): self.execute()
        self.assertNotIn('terraform-apply', self.events)
        self.assertEqual(json.loads((self.root / 'receipts/schema.json').read_bytes())['status'], 'started')
        self.fail_upload = False
        with self.assertRaises(ValueError): self.execute()
        self.assertNotIn('terraform-apply', self.events)

    def test_existing_target_and_unreviewed_owner_reject_before_storage(self):
        with self.assertRaises(ValueError): self.execute(fresh=lambda: False)
        self.assertEqual(self.calls, [])
        with self.assertRaises(ValueError):
            run_saved_bootstrap(self.saved, 'schema-apply', self.root / 'receipts/schema.json',
                'sandboxkit', 'source-pin', self.review['tfvars_sha256'], ['wrong-owner'], lambda: True,
                lambda: b'{}', self.publisher)
        self.assertEqual(self.calls, [])

    def test_reapply_updates_and_receipt_disappearance_fail(self):
        self.plan['resource_changes'][0]['change']['actions'] = ['update']
        with self.assertRaises(ValueError): assert_bootstrap_reapply(self.plan)
        self.plan['resource_changes'][0]['change']['actions'] = ['create']
        self.execute()
        (self.root / 'receipts/schema.json').unlink()
        with self.assertRaises(ValueError): self.publisher()


if __name__ == '__main__': unittest.main()

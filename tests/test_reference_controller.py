"""Actual controller/store/plan/collector wiring with no cloud or Terraform run."""
import base64
import copy
import datetime
import hashlib
import io
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
from reference_checkpoint_store import CheckpointStore
from reference_collectors import KubernetesCollector
from reference_controller import (ProductionController, OperationJournal, PlanOwner,
    SchemaOwner, ReconciliationRequired, ControllerAndCleanupError, SOURCE_FILES, canonical, sha, write_diagnostics)
from reference_release import ReleaseCollector
from reference_runtime import Commands, SavedPlan
from reference_bootstrap import ReceiptPublisher
from reference_postgres import PostgresCollector, SchemaSetCollector


class Controller(unittest.TestCase):
    def setUp(self):
        # Controller journal tests inject disposal permission; live gating is
        # exercised separately through real SavedPlan.apply in test_destroy_guard.
        gate = patch('destroy_guard.before_disposal', return_value=None)
        gate.start(); self.addCleanup(gate.stop)
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.guard = patch.dict(os.environ, KIT_OPERATION_GUARD='environment/' + REFERENCE)
        self.guard.start(); self.addCleanup(self.guard.stop)
        self.now = datetime.datetime.now(datetime.timezone.utc)
        self.expiry = self.now + datetime.timedelta(hours=1)
        self.objects, self.events, self.calls = {}, [], []
        self.fail_apply, self.fail_put, self.fail_cleanup = None, False, False
        self.bad_cluster, self.listing_faults, self.corrupt_download = False, {}, False
        self.new_runner = 0
        self.lose_upload_ack, self.use_cleanup_reserve = False, False
        self.fail_report_upload = False
        self.storage = {'profile': 'fixture', 'region': 'ap-south-1', 'account_id': '123456789012',
            'bucket': 'reviewed-fixture-bucket', 'kms_key_arn': 'arn:aws:kms:ap-south-1:123456789012:key/fixture-key',
            'environment': REFERENCE, 'operation_id': 'controller-fixture',
            'retain_until': (self.now + datetime.timedelta(days=1)).isoformat(),
            'prefix': 'environments/' + REFERENCE + '/checkpoints/controller-fixture/'}
        self.files = self.root / 'inputs'; self.files.mkdir(mode=0o700)
        self.source = {name: sha((KIT / name).read_bytes()) for name in sorted(SOURCE_FILES)}
        self.lock = self.put('lock.json', b'{"fixture":"not-a-production-lock"}')
        self.binding = {'environment': REFERENCE, 'operation_id': 'controller-fixture',
                        'source_sha256': sha(canonical(self.source)), 'lock_sha256': self.lock['sha256']}
        self.kubeconfigs = {cluster: self.put(cluster + '.kubeconfig', ('fixture-' + cluster).encode()) for cluster in ('main', 'observ')}
        self.contract = {'schema_version': 1, 'version': 'reviewed-image-contract', 'cluster': 'main', 'cluster_uid': 'fixture-main-uid',
            'resources': [{'kind': 'Deployment', 'name': 'fixture', 'namespace': 'fixture', 'replicas': 1,
                           'images': ['fixture.invalid/app@sha256:' + 'a' * 64]}]}
        self.contract_file = self.put('workloads.json', canonical(self.contract))
        self.plans, self.plan_reviews = {}, {}
        bound = [{'path': str(KIT / name), 'sha256': digest, 'private': False} for name, digest in self.source.items()]
        bound += [{'path': row['path'], 'sha256': row['sha256'], 'private': True}
                  for row in [self.lock, self.contract_file, *self.kubeconfigs.values()]]
        for name in ('first', 'second', 'cleanup'):
            address = 'module.' + name + '.resource'
            if name == 'cleanup':
                resource = {'mode': 'managed', 'address': address, 'type': 'aws_instance', 'change': {
                    'actions': ['delete'], 'before': {'id': 'i-fixture', 'tags': {
                        'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': REFERENCE + '-sandbox-kit'}}, 'after': None}}
            else:
                resource = {'mode': 'managed', 'address': address, 'type': 'helm_release', 'change': {
                    'actions': ['create'], 'before': None, 'after': {'name': name}}}
            plan = {'resource_changes': [resource]}
            self.plans[name] = plan
            review = {'approved': True, 'authorization_id': 'offline-fixture-only', 'capacity_apply_allowed': False,
                      'bound_files': copy.deepcopy(bound), 'allowed_addresses': [address], 'disposal': name == 'cleanup'}
            for label, raw in [('tfvars', b'{"fixture":"only"}'), ('plan', name.encode()), ('plan_json', canonical(plan))]:
                record = self.put(name + '-' + label, raw)
                review[label + '_path'], review[label + '_sha256'] = record['path'], record['sha256']
            self.plan_reviews[name] = review
        self.controller = self.build()

    def put(self, name, raw):
        path = self.files / name; path.write_bytes(raw); path.chmod(0o600)
        return {'path': str(path), 'sha256': sha(raw)}

    def build(self, write_review=True):
        self.new_runner += 1
        work = self.root / ('runner-' + str(self.new_runner)); work.mkdir(mode=0o700)
        def commands(name, expiry):
            return Commands(work / name, expiry.isoformat(), REFERENCE, run=self.run_command, now=lambda: self.now)
        deploy = commands('deploy', self.expiry - datetime.timedelta(minutes=5))
        cleanup = commands('cleanup', self.expiry)
        store = CheckpointStore(commands('storage', self.expiry), self.storage)
        kube = KubernetesCollector(deploy, 'kubectl', self.kubeconfigs)
        owners = {name: PlanOwner(SavedPlan(deploy, self.root, self.plan_reviews[name]),
                                 ReleaseCollector(kube, self.contract_file['path'], self.contract_file['sha256']))
                  for name in ('first', 'second')}
        disposal = SavedPlan(cleanup, self.root, self.plan_reviews['cleanup'])
        self.review = {'schema_version': 1, 'approved': True, 'authorization_id': 'offline-fixture-only',
            'capacity_apply_allowed': False, 'binding': self.binding, 'expires_at': self.expiry.isoformat(),
            'cleanup_reserve_seconds': 300, 'source_files': self.source, 'lock': self.lock,
            'owners': [{'name': name, 'requires': [] if name == 'first' else ['first'],
                        'identity_sha256': sha(canonical(owner.identity))} for name, owner in owners.items()],
            'disposal_sha256': sha(canonical({'terraform_root': str(self.root), 'review': disposal.review})),
            'checkpoint_store_sha256': sha(canonical(self.storage))}
        if write_review:
            self.review_file = self.put('controller-review.json', canonical(self.review))
        directory = work / 'journal'; directory.mkdir(mode=0o700)
        journal = OperationJournal(store, directory, self.binding, self.review_file['sha256'], list(owners))
        return ProductionController(self.review_file['path'], self.review_file['sha256'], owners, disposal, journal)

    def run_command(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[0] == 'terraform':
            name = Path(argv[-1]).read_bytes().decode()
            if 'show' in argv:
                raw = canonical(self.plans[name])
            else:
                self.events.append('apply-' + name)
                if name == 'first' and self.use_cleanup_reserve:
                    self.now = self.expiry - datetime.timedelta(minutes=5)
                if name == self.fail_apply or (name == 'cleanup' and self.fail_cleanup):
                    return types.SimpleNamespace(returncode=1, stdout=b'', stderr=b'protected fixture failure')
                raw = b'fixture-apply'
        elif argv[0] == 'psql':
            service = next(a for a in argv if a.startswith('--dbname=service=')).split('=')[-1]
            if service == 'admin':
                value = {'connected_database': 'postgres', 'databases': ['postgres']}
            elif b'pg_constraint' in kwargs.get('input', b''):
                value = {'fixture.sample': []}
            else:
                value = {'database': service, 'tables': {'fixture.sample': [{'name': 'id', 'type': 'text', 'nullable': False}]}}
            raw = canonical(value)
        elif argv[0] == 'kubectl':
            if '--all-namespaces' in argv:
                resource = argv[argv.index('get') + 1]
                kind = {'deployments': 'Deployment', 'statefulsets': 'StatefulSet',
                        'daemonsets': 'DaemonSet', 'jobs': 'Job'}[resource]
                items = [{'kind': kind, 'metadata': {'namespace': row['namespace'], 'name': row['name']}}
                         for row in self.contract['resources'] if row['kind'] == kind]
                raw = canonical({'kind': kind + 'List', 'items': items})
            elif 'namespace' in argv:
                raw = canonical({'metadata': {'name': 'kube-system', 'uid': 'wrong' if self.bad_cluster else 'fixture-main-uid'}})
            elif 'replicasets' in argv:
                raw = canonical({'items': [{'metadata': {'uid': 'rs', 'ownerReferences': [{'uid': 'workload', 'controller': True}]}}]})
            elif 'pods' in argv:
                image = self.workload()['spec']['template']['spec']['containers'][0]['image']
                raw = canonical({'items': [{'metadata': {'ownerReferences': [{'uid': uid, 'controller': True}]},
                    'spec': {'containers': [{'name': 'app', 'image': image}]},
                    'status': {'containerStatuses': [{'name': 'app', 'imageID': 'sha256:' + 'a'*64}]}} for uid in ('rs', 'workload')]})
            else:
                raw = canonical(self.workload())
        elif 'get-caller-identity' in argv:
            raw = canonical({'Account': self.storage['account_id']})
        elif 'list-object-versions' in argv:
            prefix = argv[argv.index('--prefix') + 1]
            raw = canonical({'IsTruncated': False, 'Versions': [
                {'Key': key, 'VersionId': row['version'], 'IsLatest': True}
                for key, row in sorted(self.objects.items()) if key.startswith(prefix)], **self.listing_faults})
        elif 'put-object' in argv:
            if self.fail_put:
                return types.SimpleNamespace(returncode=1, stdout=b'', stderr=b'fixture storage outage')
            key = argv[argv.index('--key') + 1]; body = Path(argv[argv.index('--body') + 1]).read_bytes()
            if self.fail_report_upload and json.loads(body).get('status') == 'verified':
                return types.SimpleNamespace(returncode=1, stdout=b'', stderr=b'fixture report retention failure')
            if key in self.objects:
                return types.SimpleNamespace(returncode=1, stdout=b'', stderr=b'precondition failed')
            version = 'version-' + str(len(self.objects) + 1)
            self.objects[key] = {'raw': body, 'version': version}
            if self.lose_upload_ack:
                raise subprocess.TimeoutExpired(argv, timeout=1)
            value = json.loads(body)
            if '/journal/' in key:
                states = ','.join(row['status'] for row in value['state']['owners'].values())
                self.events.append('journal-' + states + '-' + value['state']['cleanup'])
            raw = canonical({'VersionId': version, 'ChecksumSHA256': base64.b64encode(hashlib.sha256(body).digest()).decode()})
        elif 'get-object' in argv:
            key = argv[argv.index('--key') + 1]
            Path(argv[-1]).write_bytes(b'corrupt' if self.corrupt_download else self.objects[key]['raw'])
            raw = b'{}'
        else:
            key = argv[argv.index('--key') + 1]; row = self.objects[key]; body = row['raw']
            raw = canonical({'VersionId': row['version'], 'ChecksumSHA256': base64.b64encode(hashlib.sha256(body).digest()).decode(),
                'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': self.storage['kms_key_arn'], 'Metadata': {'sha256': sha(body)},
                'ObjectLockMode': 'COMPLIANCE', 'ObjectLockRetainUntilDate': self.storage['retain_until'], 'ContentLength': len(body)})
        return types.SimpleNamespace(returncode=0, stdout=raw, stderr=b'')

    def workload(self):
        return {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {
            'name': 'fixture', 'namespace': 'fixture', 'generation': 2, 'uid': 'workload'},
            'spec': {'replicas': 1, 'template': {'spec': {'containers': [{'name': 'app', 'image': self.contract['resources'][0]['images'][0]}]}}},
            'status': {'observedGeneration': 2, 'replicas': 1, 'updatedReplicas': 1, 'readyReplicas': 1, 'availableReplicas': 1}}

    def test_concrete_order_checkpoints_precede_mutation_and_cleanup_once(self):
        result = self.controller.execute()
        self.assertEqual(self.events, ['journal-started,pending-pending', 'apply-first', 'journal-verified,pending-pending',
            'journal-verified,started-pending', 'apply-second', 'journal-verified,verified-pending',
            'journal-verified,verified-started', 'apply-cleanup', 'journal-verified,verified-applied'])
        self.assertEqual(result['owners_verified'], ['first', 'second'])
        self.assertFalse(result['runtime_accepted'])
        self.assertFalse(result['scoped_disposal_independently_verified'])
        with self.assertRaises(ReconciliationRequired): self.controller.execute()
        self.assertEqual(self.events.count('apply-cleanup'), 1)

    def test_owner_failure_stops_dependents_and_still_disposes(self):
        self.fail_apply = 'first'
        with self.assertRaises(RuntimeError): self.controller.execute()
        self.assertNotIn('apply-second', self.events)
        self.assertEqual(self.events.count('apply-cleanup'), 1)
        last = json.loads(next(reversed(self.objects.values()))['raw'])
        self.assertEqual(last['state']['owners']['first']['status'], 'started')
        self.assertEqual(last['state']['cleanup'], 'applied')

    def test_later_owner_failure_keeps_the_earlier_verified_report(self):
        self.fail_apply = 'second'
        with self.assertRaises(RuntimeError): self.controller.execute()
        state = self.controller.journal.state
        self.assertEqual(state['owners']['first']['status'], 'verified')
        self.assertEqual(state['owners']['second']['status'], 'started')
        reference = json.loads(state['owners']['first']['report_reference']['reference'])
        self.assertIn(reference['key'], self.objects)
        self.assertEqual(self.events.count('apply-cleanup'), 1)

    def test_missing_durable_report_prevents_verification_and_dependent_apply(self):
        self.fail_report_upload = True
        with self.assertRaises(RuntimeError): self.controller.execute()
        self.assertEqual(self.controller.journal.state['owners']['first'], {'status': 'started'})
        self.assertNotIn('apply-second', self.events)
        self.assertEqual(self.events.count('apply-cleanup'), 1)

    def test_capacity_owner_and_callback_substitution_are_rejected_before_commands(self):
        self.controller.owners['first'] = lambda: {'status': 'verified'}
        with self.assertRaises(ValueError): self.controller.execute()
        self.assertEqual(self.calls, [])
        self.plans['first']['resource_changes'][0]['type'] = 'aws_instance'
        record = self.put('first-plan_json', canonical(self.plans['first']))
        self.plan_reviews['first']['plan_json_sha256'] = record['sha256']
        with self.assertRaises(ValueError): self.build()
        self.assertEqual(self.calls, [])

    def test_primary_and_cleanup_errors_both_retained(self):
        self.fail_apply, self.fail_cleanup = 'first', True
        with self.assertRaises(ControllerAndCleanupError) as caught: self.controller.execute()
        self.assertEqual(len(caught.exception.exceptions), 2)
        self.assertNotIn('apply-second', self.events)

    def test_storage_outage_blocks_deployment_but_not_authorized_disposal(self):
        self.fail_put = True
        with self.assertRaises(ControllerAndCleanupError): self.controller.execute()
        self.assertNotIn('apply-first', self.events)
        self.assertNotIn('apply-second', self.events)
        self.assertEqual(self.events.count('apply-cleanup'), 1)

    def test_storage_and_disposal_failures_are_both_preserved(self):
        self.fail_put, self.fail_cleanup = True, True
        with self.assertRaises(ControllerAndCleanupError) as caught: self.controller.execute()
        cleanup = caught.exception.exceptions[1]
        self.assertIsInstance(cleanup, ControllerAndCleanupError)
        self.assertEqual(len(cleanup.exceptions), 2)

    def test_lost_upload_ack_is_never_retried_or_used_to_authorize_mutation(self):
        self.lose_upload_ack = True
        with self.assertRaises(ControllerAndCleanupError): self.controller.execute()
        self.assertNotIn('apply-first', self.events)
        self.assertEqual(len(self.objects), 1)
        self.assertEqual(sum('put-object' in c for c in self.calls), 1)
        self.assertEqual(self.events.count('apply-cleanup'), 1)
        self.lose_upload_ack = False
        with self.assertRaises(ReconciliationRequired): self.build(write_review=False).execute()

    def test_deployment_deadline_preserves_the_reviewed_cleanup_reserve(self):
        self.use_cleanup_reserve = True
        with self.assertRaises(ValueError): self.controller.execute()
        self.assertNotIn('apply-second', self.events)
        self.assertEqual(self.events.count('apply-cleanup'), 1)
        self.assertLess(self.now, self.expiry)

    def seed(self, verified=False):
        journal = self.controller.journal; journal.load()
        state = {'owners': {'first': {'status': 'started'}, 'second': {'status': 'pending'}}, 'cleanup': 'pending'}
        journal.append(state)
        if verified:
            report = self.controller.owners['first'].collector.verify()
            record = self.put('seed-report.json', report)
            reference = journal.store.publish(record['path'], record['sha256'])
            state['owners']['first'] = {'status': 'verified', 'report_sha256': record['sha256'], 'report_reference': reference, 'checkpoint': None}
            journal.append(state)

    def test_runner_loss_restores_started_and_refuses_any_replay(self):
        self.seed()
        restarted = self.build(write_review=False)
        with self.assertRaises(ReconciliationRequired): restarted.execute()
        self.assertFalse(any(e.startswith('apply-') for e in self.events))

    def test_runner_loss_rechecks_verified_owner_without_reapplying_it(self):
        self.seed(verified=True)
        restarted = self.build(write_review=False)
        self.authorize_resume(restarted)
        result = restarted.execute()
        self.assertNotIn('apply-first', self.events)
        self.assertIn('apply-second', self.events)
        self.assertTrue(any(c[0] == 'kubectl' for c in self.calls))
        self.assertFalse(result['runtime_accepted'])

    def test_restored_verified_owner_is_rechecked_before_dependents(self):
        self.seed(verified=True)
        self.bad_cluster = True
        restarted = self.build(write_review=False); self.authorize_resume(restarted)
        with self.assertRaises(ValueError): restarted.execute()
        self.assertNotIn('apply-first', self.events)
        self.assertNotIn('apply-second', self.events)
        self.assertEqual(self.events.count('apply-cleanup'), 1)

    def authorize_resume(self, controller):
        value = {'approved': True, 'authorization_id': 'separately-reviewed-offline-fixture',
            'controller_review_sha256': self.review_file['sha256'],
            'last_reference': self.controller.journal.records[-1],
            'environment': REFERENCE, 'operation_id': self.binding['operation_id'],
            'disposal_not_started': True, 'expires_at': self.expiry.isoformat()}
        controller.resume_review = self.put('resume-review.json', canonical(value))

    def test_checkpoint_alone_cannot_authorize_resume_after_unrecorded_disposal(self):
        self.seed(verified=True)
        with self.assertRaises(ReconciliationRequired): self.build(write_review=False).execute()
        self.assertFalse(any(e.startswith('apply-') for e in self.events))

    def test_stale_resume_review_and_started_disposal_assertion_are_rejected(self):
        self.seed(verified=True)
        for field, value in [('disposal_not_started', False), ('controller_review_sha256', 'b' * 64),
                             ('operation_id', 'other'), ('expires_at', (self.now - datetime.timedelta(seconds=1)).isoformat())]:
            with self.subTest(field=field):
                restarted = self.build(write_review=False); self.authorize_resume(restarted)
                review = json.loads(Path(restarted.resume_review['path']).read_bytes()); review[field] = value
                restarted.resume_review = self.put('resume-review.json', canonical(review))
                with self.assertRaises(ReconciliationRequired): restarted.execute()
        self.assertFalse(any(e.startswith('apply-') for e in self.events))

    def test_nested_cleanup_failure_details_survive_private_diagnostics(self):
        error = ControllerAndCleanupError(ValueError('primary fixture failure'),
            ControllerAndCleanupError(RuntimeError('checkpoint fixture failure'), RuntimeError('cleanup fixture failure')))
        stream = io.StringIO(); write_diagnostics(error, stream)
        for text in ('primary fixture failure', 'checkpoint fixture failure', 'cleanup fixture failure'):
            self.assertIn(text, stream.getvalue())

    def test_completed_cleanup_is_never_replayed_on_fresh_runner(self):
        self.controller.execute()
        before = len(self.events)
        with self.assertRaises(ReconciliationRequired): self.build(write_review=False).execute()
        self.assertEqual(before, len(self.events))

    def test_corrupt_download_and_changed_source_binding_prevent_recovery_mutation(self):
        self.seed()
        self.corrupt_download = True
        with self.assertRaises(ValueError): self.build(write_review=False).execute()
        self.assertFalse(any(e.startswith('apply-') for e in self.events))

    def test_validly_checksummed_journal_from_another_source_is_rejected(self):
        self.seed()
        key, row = next(iter(self.objects.items()))
        value = json.loads(row['raw']); value['binding']['source_sha256'] = 'f' * 64
        raw = canonical(value); new_key = self.storage['prefix'] + 'journal/000001-' + sha(raw) + '.json'
        del self.objects[key]; self.objects[new_key] = {**row, 'raw': raw}
        with self.assertRaises(ValueError): self.build(write_review=False).execute()
        self.assertFalse(any(e.startswith('apply-') for e in self.events))

    def test_restored_report_corruption_blocks_dependent_mutation(self):
        self.seed(verified=True)
        retained = self.controller.journal.state['owners']['first']['report_reference']
        reference = json.loads(retained['reference'])
        self.objects[reference['key']]['raw'] = b'corrupt'
        restarted = self.build(write_review=False); self.authorize_resume(restarted)
        with self.assertRaises(ValueError): restarted.execute()
        self.assertNotIn('apply-first', self.events)
        self.assertNotIn('apply-second', self.events)

    def test_missing_forked_deleted_or_paginated_journal_refuses_recovery(self):
        self.seed(verified=True)
        versions = [{'Key': key, 'VersionId': row['version'], 'IsLatest': True} for key, row in sorted(self.objects.items()) if '/journal/' in key]
        cases = [{'IsTruncated': True}, {'DeleteMarkers': [{'Key': versions[0]['Key']}]},
                 {'Versions': versions[1:]}, {'Versions': versions + [versions[0]]},
                 {'Versions': [{**versions[0], 'IsLatest': False}]}]
        for faults in cases:
            with self.subTest(faults=faults):
                self.listing_faults = faults
                with self.assertRaises(ValueError): self.build(write_review=False).execute()
        self.assertFalse(any(e.startswith('apply-') for e in self.events))

    def test_wrong_cluster_fails_collector_and_stops_dependent_owner(self):
        self.bad_cluster = True
        with self.assertRaises(ValueError): self.controller.execute()
        self.assertNotIn('apply-second', self.events)
        self.assertIn('apply-cleanup', self.events)

    def test_changed_bound_input_stops_before_any_storage_or_deployment(self):
        Path(self.contract_file['path']).write_bytes(b'changed')
        with self.assertRaises(ValueError): self.controller.execute()
        self.assertEqual(self.calls, [])

    def test_expired_owner_deadline_and_lost_guard_prevent_any_commands(self):
        self.now = self.expiry
        with self.assertRaises(ValueError): self.controller.execute()
        self.assertEqual(self.calls, [])
        self.now -= datetime.timedelta(hours=1)
        with patch.dict(os.environ, KIT_OPERATION_GUARD='environment/other'):
            with self.assertRaises(ValueError): self.controller.execute()
        self.assertEqual(self.calls, [])

    def test_regressed_or_unready_workload_fails_while_controller_image_differences_are_reported(self):
        collector = self.controller.owners['first'].collector
        original = self.workload()
        cases = []
        for field, value in [('observedGeneration', 1), ('availableReplicas', 0), ('updatedReplicas', 0)]:
            row = copy.deepcopy(original); row['status'][field] = value; cases.append(row)
        for value in cases:
            with self.subTest(value=value), patch.object(self, 'workload', return_value=value), \
                    patch('reference_release.time', types.SimpleNamespace(monotonic=iter([0, 301]).__next__, sleep=lambda _: None)), self.assertRaises(ValueError):
                collector.verify()
        wrong_image = copy.deepcopy(original)
        wrong_image['spec']['template']['spec']['containers'][0]['image'] = 'fixture:latest'
        with patch.object(self, 'workload', return_value=wrong_image):
            report = json.loads(collector.verify())
        self.assertEqual(report['status'], 'verified')
        self.assertFalse(report['workloads'][0]['image_comparison']['controller_images_match_review'])

    def test_controller_schema_freshness_actual_saved_plan_and_durable_receipt_path(self):
        commands = self.controller.owners['first'].plan.commands
        service = self.put('postgres.services', b'fixture-libpq-only')
        collectors, contracts, sources = {}, {}, []
        for index in range(15):
            db = 'mosip_fixture' + str(index); pin = format(index + 1, '040x')
            sources.append({'purpose': 'schema:' + db, 'status': 'resolved', 'commit': pin, 'repository': 'fixture://source'})
            contracts[db] = {'database': db, 'version': pin, 'repository': 'fixture://source',
                'constraints': {'fixture.sample': []}, 'check_constraints': {'fixture.sample': []},
                'source_files_sha256': {'ddl.sql': 'a' * 64}, 'scope': 'fixture schema', 'excluded': [],
                'tables': {'fixture.sample': [{'name': 'id', 'type': 'text', 'nullable': False}]}}
            collectors[db] = PostgresCollector(commands, service['path'], service['sha256'], db)
        previous = self.lock['sha256']
        self.lock = self.put('lock.json', canonical({'resolved_config_data_sources': sources}))
        self.binding['lock_sha256'] = self.lock['sha256']
        packet = self.put('schema-contract.json', canonical({'schema_version': 1, 'lock_sha256': self.lock['sha256'],
            'contracts': contracts, 'runtime_accepted': False, 'source_scripts_executed': False}))
        collector = SchemaSetCollector(packet['path'], packet['sha256'], self.lock['path'], self.lock['sha256'], collectors,
                                      PostgresCollector(commands, service['path'], service['sha256'], 'admin'))
        for review in self.plan_reviews.values():
            for row in review['bound_files']:
                if row['sha256'] == previous: row['sha256'] = self.lock['sha256']
            review['bound_files'] += [{'path': row['path'], 'sha256': row['sha256'], 'private': True} for row in (packet, service)]
        address = 'module.first.module.postgres_init.helm_release.external'
        self.plans['first']['resource_changes'][0].update(address=address)
        self.plans['first']['resource_changes'][0]['change']['after']['name'] = 'postgres-init'
        saved = self.controller.owners['first'].plan
        saved.review['allowed_addresses'] = [address]
        record = self.put('first-plan_json', canonical(self.plans['first']))
        saved.review['plan_json_sha256'] = record['sha256']
        receipts = self.root / 'schema-receipts'; receipts.mkdir(mode=0o700)
        publications = self.root / 'schema-publications'; publications.mkdir(mode=0o700)
        expected = {'schema.json': {'version': collector.version, 'inputs_sha256': saved.review['tfvars_sha256']}}
        publisher = ReceiptPublisher(receipts, publications, self.binding, expected, self.controller.journal.store)
        owners = {**self.controller.owners, 'first': SchemaOwner(saved, collector, publisher, receipts / 'schema.json', [address])}
        review = copy.deepcopy(self.review); review['binding'] = self.binding; review['lock'] = self.lock
        for row in review['owners']: row['identity_sha256'] = sha(canonical(owners[row['name']].identity))
        disposal = self.controller.disposal
        review['disposal_sha256'] = sha(canonical({'terraform_root': str(self.root), 'review': disposal.review}))
        record = self.put('schema-controller-review.json', canonical(review))
        work = self.root / 'schema-journal'; work.mkdir(mode=0o700)
        journal = OperationJournal(self.controller.journal.store, work, self.binding, record['sha256'], list(owners))
        controller = ProductionController(record['path'], record['sha256'], owners, disposal, journal)
        with patch.dict(os.environ, PGSERVICEFILE=service['path']):
            result = controller.execute()
        self.assertFalse(result['runtime_accepted'])
        self.assertEqual(self.events.count('apply-first'), 1)
        self.assertEqual(sum(argv[0] == 'psql' for argv in self.calls), 46)
        bundle_states = [json.loads(base64.b64decode(json.loads(row['raw'])['receipts']['schema.json']['content']))['status']
                         for key, row in self.objects.items() if 'receipts' in json.loads(row['raw'])]
        self.assertEqual(bundle_states, ['started', 'verified'])
        self.assertIsNotNone(journal.state['owners']['first']['checkpoint'])

    def runtime_inputs(self):
        rows = {}
        for name in ('first', 'second'):
            rows[name] = {'kind': 'saved-plan', 'terraform_root': str(self.root),
                'plan_review': self.put(name + '-review.json', canonical(self.plan_reviews[name])),
                'collector': {'kind': 'kubernetes-workloads', 'kubectl': 'kubectl', 'kubeconfigs': self.kubeconfigs,
                              'contract': self.contract_file}}
        return self.put('runtime-inputs.json', canonical({'owners': rows,
            'disposal': {'terraform_root': str(self.root), 'plan_review': self.put('cleanup-review.json', canonical(self.plan_reviews['cleanup']))},
            'checkpoint_store': self.put('storage-review.json', canonical(self.storage))}))

    def test_real_cli_preflight_wires_actual_owners_without_any_commands(self):
        inputs = self.runtime_inputs()
        result = subprocess.run([sys.executable, str(KIT / 'scripts/operations/reference_controller.py'),
            '--review', self.review_file['path'], '--review-sha256', self.review_file['sha256'],
            '--inputs', inputs['path'], '--inputs-sha256', inputs['sha256'],
            '--work', str(self.root / 'cli-preflight')], capture_output=True, check=False, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout), {'local_configuration_verified': True, 'commands_executed': False, 'runtime_accepted': False})
        self.assertFalse(list((self.root / 'cli-preflight/deploy-commands').iterdir()))
        self.assertFalse(list((self.root / 'cli-preflight/storage-commands').iterdir()))

    def test_real_cli_rejects_changed_protected_inputs_without_exposing_values(self):
        inputs = self.runtime_inputs()
        secret_fixture = 'DO-NOT-PRINT-PROTECTED-FIXTURE'
        Path(inputs['path']).write_text(secret_fixture)
        result = subprocess.run([sys.executable, str(KIT / 'scripts/operations/reference_controller.py'),
            '--review', self.review_file['path'], '--review-sha256', self.review_file['sha256'],
            '--inputs', inputs['path'], '--inputs-sha256', inputs['sha256'],
            '--work', str(self.root / 'cli-rejected')], capture_output=True, check=False, timeout=20)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(secret_fixture, (result.stdout + result.stderr).decode())
        self.assertFalse(json.loads(result.stdout)['commands_executed'])

    def test_native_tag_and_digest_is_reported_without_failing_ready_workload(self):
        collector = self.controller.owners['first'].collector
        # Use the workload collector directly, retaining real cluster identity/readiness checks.
        kube = collector.kubernetes
        release = ReleaseCollector(kube, self.contract_file['path'], self.contract_file['sha256'])
        actual = self.workload()
        actual['spec']['template']['spec']['containers'][0]['image'] = 'fixture.invalid/app:v1@sha256:' + 'a' * 64
        with patch.object(self, 'workload', return_value=actual):
            self.assertEqual(json.loads(release.verify())['status'], 'verified')
        actual['spec']['template']['spec']['containers'][0]['image'] = 'fixture.invalid/app:v1@sha256:' + 'b' * 64
        with patch.object(self, 'workload', return_value=actual):
            report = json.loads(release.verify())
        self.assertEqual(report['status'], 'verified')
        self.assertEqual(report['workloads'][0]['image_comparison']['controller_images_match_review'], False)

    def test_passive_readiness_cannot_waive_an_arbitrary_workload(self):
        contract = copy.deepcopy(self.contract)
        row = contract['resources'][0]
        row.update(kind='StatefulSet', namespace='activemq', name='activemq-activemq-artemis-slave', readiness_mode='artemis-standby')
        kube = self.controller.owners['first'].collector.kubernetes
        record = self.put('standby-contract', canonical(contract))
        ReleaseCollector(kube, record['path'], record['sha256'])
        for field, value in [('name', 'other'), ('kind', 'Deployment'), ('namespace', 'other'), ('replicas', 2), ('readiness_mode', 'ignore')]:
            changed = copy.deepcopy(contract); changed['resources'][0][field] = value
            record = self.put('bad-standby-' + field, canonical(changed))
            with self.subTest(field=field), self.assertRaises(ValueError):
                ReleaseCollector(kube, record['path'], record['sha256'])

    def test_all_supported_workloads_require_their_actual_current_ready_state(self):
        base_contract = copy.deepcopy(self.contract)
        for kind in ('StatefulSet', 'DaemonSet', 'Job'):
            with self.subTest(kind=kind):
                contract = copy.deepcopy(base_contract); contract['resources'][0]['kind'] = kind
                self.contract = contract
                record = self.put('contract-' + kind, canonical(contract))
                kube = self.controller.owners['first'].collector.kubernetes
                collector = ReleaseCollector(kube, record['path'], record['sha256'])
                actual = self.workload(); actual['kind'] = kind
                if kind == 'StatefulSet':
                    actual['status'].update(currentReplicas=1, currentRevision='fixture-v2', updateRevision='fixture-v2')
                    bad = copy.deepcopy(actual); bad['status']['currentRevision'] = 'fixture-v1'
                elif kind == 'DaemonSet':
                    actual['status'] = {'observedGeneration': 2, 'desiredNumberScheduled': 1, 'currentNumberScheduled': 1,
                        'updatedNumberScheduled': 1, 'numberReady': 1, 'numberAvailable': 1}
                    bad = copy.deepcopy(actual); bad['status']['numberMisscheduled'] = 1
                else:
                    actual['apiVersion'] = 'batch/v1'; actual['status'] = {'succeeded': 1, 'conditions': [{'type': 'Complete', 'status': 'True'}]}
                    bad = copy.deepcopy(actual); bad['status']['conditions'].append({'type': 'Failed', 'status': 'True'})
                with patch.object(self, 'workload', return_value=actual):
                    self.assertEqual(json.loads(collector.verify())['status'], 'verified')
                with patch.object(self, 'workload', return_value=bad), \
                        patch('reference_release.time', types.SimpleNamespace(monotonic=iter([0, 301]).__next__, sleep=lambda _: None)), self.assertRaises(ValueError):
                    collector.verify()


if __name__ == '__main__': unittest.main()

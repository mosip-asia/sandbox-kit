"""Runtime acceptance assertions reject incomplete bootstrap and reconciliation."""
import copy
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from reference_acceptance import assert_storage, assert_bootstrap_outcomes, assert_rancher_generated, assert_normal_reapply
from reference_execution import PHASES, execute_reference, ReferenceExecutionAndDisposalError
from reference_inputs import write_tfvars


class ReferenceAcceptance(unittest.TestCase):
    def fixture_storage(self):
        snapshots = {}
        expected = {}
        for cluster, nodes in [('main', ['main-control-1', 'main-etcd-1', 'main-worker-1']), ('observ', ['observ-control-1', 'observ-worker-1'])]:
            digest = hashlib.sha256((cluster + '-original').encode()).hexdigest()
            snapshots[cluster] = {'context_cluster': cluster, 'nodes': nodes,
                'storage_classes': [{'name': 'nfs', 'provisioner': 'nfs.csi.k8s.io'}],
                'claims': [{'name': 'original', 'phase': 'Bound', 'pv_server': cluster + '-nfs', 'pv_share': '/srv/nfs', 'data_sha256': digest}]}
            expected[cluster] = {'context_cluster': cluster, 'nodes': nodes, 'storage_classes': ['nfs'],
                'nfs_server': cluster + '-nfs', 'nfs_share': '/srv/nfs', 'original_data_sha256': {'original': digest}}
        return snapshots, expected

    def fixture_bootstrap(self):
        names = ['postgres_schema', 'postgres_masterdata', 'keycloak_database', 'keycloak_realm']
        reports = {name: json.dumps({'status': 'verified', 'applied_version': 'v1'}).encode() for name in names}
        init = {name: {'status': 'verified', 'result_sha256': hashlib.sha256(reports[name]).hexdigest(), 'applied_version': 'v1', 'expected_version': 'v1'} for name in names}
        names = ['postgres', 'activemq', 'kafka', 'elasticsearch', 'keycloak', 'minio', 'nginx']
        services = {name: {'ready': True, 'endpoints': [name + '.svc'], 'expected_endpoints': [name + '.svc']} for name in names}
        return {'outcomes': {'initializations': init, 'services': services}, 'reports': reports}

    def expected_bootstrap(self):
        return {'initializations': {name: 'v1' for name in ['postgres_schema', 'postgres_masterdata', 'keycloak_database', 'keycloak_realm']},
                'services': {name: [name + '.svc'] for name in ['postgres', 'activemq', 'kafka', 'elasticsearch', 'keycloak', 'minio', 'nginx']}}

    def test_missing_versions_reports_and_self_declared_expectations_fail(self):
        fixture = self.fixture_bootstrap()
        for missing in [None, '', ' ', 'different']:
            bad = copy.deepcopy(fixture['outcomes'])
            bad['initializations']['postgres_schema'].update(applied_version=missing, expected_version=missing)
            with self.subTest(version=missing), self.assertRaises(ValueError):
                assert_bootstrap_outcomes(bad, self.expected_bootstrap(), fixture['reports'])
        bad = copy.deepcopy(fixture['outcomes'])
        del bad['initializations']['postgres_schema']['applied_version']
        del bad['initializations']['postgres_schema']['expected_version']
        with self.assertRaises(ValueError):
            assert_bootstrap_outcomes(bad, self.expected_bootstrap(), fixture['reports'])
        reports = dict(fixture['reports'], postgres_schema=b'changed')
        with self.assertRaises(ValueError):
            assert_bootstrap_outcomes(fixture['outcomes'], self.expected_bootstrap(), reports)
        bad = copy.deepcopy(fixture['outcomes'])
        bad['services']['postgres'].update(endpoints=['wrong'], expected_endpoints=['wrong'])
        with self.assertRaises(ValueError):
            assert_bootstrap_outcomes(bad, self.expected_bootstrap(), fixture['reports'])

    def test_missing_empty_incomplete_or_malformed_credentials_fail(self):
        for credentials in [None, {}, {'other': 'a' * 64}, {'db': ''}, {'db': 'wrong'}, {'db': None}]:
            state = {'managed_state_sha256': 'b' * 64}
            if credentials is not None:
                state['credential_fingerprints'] = credentials
            with self.subTest(credentials=credentials), self.assertRaises(ValueError):
                assert_normal_reapply(state, {**state, 'destructive_initializations': []}, ['db'])

    def test_storage_checks_both_contexts_bindings_and_original_data(self):
        snapshot, expected = self.fixture_storage()
        self.assertEqual(set(assert_storage(snapshot, expected)), {'main', 'observ'})
        bad = copy.deepcopy(snapshot); bad['observ']['claims'][0]['phase'] = 'Pending'
        with self.assertRaises(ValueError): assert_storage(bad, expected)
        bad = copy.deepcopy(snapshot); bad['main']['context_cluster'] = 'observ'
        with self.assertRaises(ValueError): assert_storage(bad, expected)

    def test_initialization_results_and_required_services(self):
        fixture = self.fixture_bootstrap()
        outcomes, reports = fixture['outcomes'], fixture['reports']
        expected = self.expected_bootstrap()
        assert_bootstrap_outcomes(outcomes, expected, reports)
        bad = copy.deepcopy(outcomes); bad['initializations']['postgres_schema']['status'] = 'job-complete-only'
        with self.assertRaises(ValueError): assert_bootstrap_outcomes(bad, expected, reports)
        bad = copy.deepcopy(outcomes); del bad['services']['elasticsearch']
        with self.assertRaises(ValueError): assert_bootstrap_outcomes(bad, expected, reports)

    def test_rancher_generated_closure_and_identity(self):
        expected = {'fleet': {'version': '103.1.2', 'images': ['fleet@sha256:' + 'a' * 64]}}
        releases = [{'name': 'fleet', **expected['fleet'], 'owner': 'rancher', 'ready': True, 'reconciled': True}]
        identity = {'id': 'c-abcde', 'expected_id': 'c-abcde', 'name': REFERENCE, 'state': 'active'}
        assert_rancher_generated(releases, expected, identity, 'c-abcde')
        bad = copy.deepcopy(releases); bad[0]['owner'] = 'terraform'
        with self.assertRaises(ValueError): assert_rancher_generated(bad, expected, identity, 'c-abcde')
        bad_id = dict(identity, id='c-other')
        with self.assertRaises(ValueError): assert_rancher_generated(releases, expected, bad_id, 'c-abcde')

    def test_reapply_requires_retained_credentials_no_init_and_convergence(self):
        state = {'credential_fingerprints': {'db': 'a' * 64}, 'managed_state_sha256': 'b' * 64}
        self.assertTrue(assert_normal_reapply(state, {**state, 'destructive_initializations': []}, ['db'])['converged'])
        for delta in [{'credential_fingerprints': {'db': 'c' * 64}}, {'destructive_initializations': ['schema']}, {'managed_state_sha256': 'd' * 64}]:
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                assert_normal_reapply(state, {**state, 'destructive_initializations': [], **delta}, ['db'])

    def test_execution_runs_in_dependency_order_and_disposes_after_failure(self):
        storage, expected_storage = self.fixture_storage()
        expected_generated = {'fleet': {'version': '103.1.2', 'images': ['fleet@sha256:' + 'a' * 64]}}
        generated = {'releases': [{'name': 'fleet', **expected_generated['fleet'], 'owner': 'rancher', 'ready': True, 'reconciled': True}],
                     'cluster_identity': {'id': 'c-abcde', 'expected_id': 'c-abcde', 'name': REFERENCE, 'state': 'active'}}
        bootstrap = self.fixture_bootstrap()
        before = {'credential_fingerprints': {'db': 'a' * 64}, 'managed_state_sha256': 'b' * 64}
        after = {**before, 'destructive_initializations': []}
        events = []
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        tfvars = write_tfvars(Path(directory) / 'platform.tfvars.json',
            {'configuration': {'environment_id': REFERENCE, 'profile': 'rdi-reference'}, 'reference': {}})
        def step(name, value):
            def run(*_args): events.append(name); return value
            return run
        callbacks = {
            'host_transport': step('host_transport', {'hosts': 11}),
            'platform_inputs': step('platform_inputs', tfvars),
            'platform_apply': step('platform_apply', {'state': 'applied'}),
            'storage_assertions': step('storage_assertions', storage),
            'bootstrap_assertions': step('bootstrap_assertions', bootstrap),
            'rancher_reconcile': step('rancher_reconcile', {'active': True}),
            'generated_workload_assertions': step('generated_workload_assertions', generated),
            'platform_reapply': step('platform_reapply', before),
            'reapply_assertions': step('reapply_assertions', after),
        }
        result = execute_reference(callbacks, lambda: events.append('dispose'), expected_storage, expected_generated,
                                   tfvars['sha256'], self.expected_bootstrap(), ['db'], 'c-abcde')
        self.assertEqual(events, list(PHASES) + ['dispose'])
        self.assertTrue(result['step_2_8_assertions_passed'])
        self.assertFalse(result['step_2_8_runtime_accepted'])
        self.assertTrue(result['scoped_disposal_invoked'])
        self.assertFalse(result['scoped_disposal_passed'])
        for failed_phase in PHASES:
            events.clear()
            modified = dict(callbacks)
            def phase_failure(*args):
                events.append(failed_phase)
                raise RuntimeError('primary-' + failed_phase)
            modified[failed_phase] = phase_failure
            with self.subTest(phase=failed_phase), self.assertRaisesRegex(RuntimeError, 'primary-'):
                execute_reference(modified, lambda: events.append('dispose'), expected_storage, expected_generated,
                                  tfvars['sha256'], self.expected_bootstrap(), ['db'], 'c-abcde')
            self.assertEqual(events[-1], 'dispose')
            self.assertEqual(events[:-1], list(PHASES[:PHASES.index(failed_phase) + 1]))
        def primary_failure(*args): raise RuntimeError('primary')
        def cleanup_failure(): raise OSError('cleanup')
        modified = dict(callbacks, host_transport=primary_failure)
        with self.assertRaises(ReferenceExecutionAndDisposalError) as caught:
            execute_reference(modified, cleanup_failure, expected_storage, expected_generated,
                              tfvars['sha256'], self.expected_bootstrap(), ['db'], 'c-abcde')
        self.assertEqual([str(e) for e in caught.exception.exceptions], ['primary', 'cleanup'])
        events.clear()
        def fail(_state): events.append('bootstrap_assertions'); raise RuntimeError('fixture')
        callbacks['bootstrap_assertions'] = fail
        with self.assertRaises(RuntimeError): execute_reference(callbacks, lambda: events.append('dispose'),
                expected_storage, expected_generated, tfvars['sha256'], self.expected_bootstrap(), ['db'], 'c-abcde')
        self.assertEqual(events, ['host_transport', 'platform_inputs', 'platform_apply', 'storage_assertions', 'bootstrap_assertions', 'dispose'])


if __name__ == '__main__': unittest.main()

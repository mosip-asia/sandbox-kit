"""Capability orchestration tests. No AWS, Kubernetes or Terraform execution."""
import copy
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT/'scripts/operations'), str(KIT/'scripts/implementation')]
from esignet_operation import (Operation, assert_phase_plan, classify_presence, state_inventory,
                               initializer_scope, RELEASES, INITIALIZER, assert_phase_inputs)
from esignet_capacity import admit, quantity, database_requirements
from esignet_lifecycle import protect_retained
from esignet_lifecycle import integration_targets, INTEGRATION_TARGETS, artifact_copy_targets, selected_artifact_copy_targets, WRAPPER_KEY, WRAPPER_URL
from reference_runtime import assert_plan
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from reference_stages import run_stages
from reference_first_run import initialize_stage, InitializationRecord


def change(address, actions, kind='helm_release', before=None, after=None):
    return {'mode': 'managed', 'address': address, 'type': kind,
            'change': {'actions': actions, 'before': before or {}, 'after': after or {}}}


class IAMRecovery(unittest.TestCase):
    def token(self):
        claims = {'iss': 'https://iam.sandboxkit.sandbox.fixture.invalid/auth/realms/master',
                  'azp': 'admin-cli', 'realm_access': {'roles': []}}
        payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')
        return 'header.'+payload+'.signature'

    def response(self, status, value=None):
        return types.SimpleNamespace(status_code=status, content=b'{}', json=lambda: value or {})

    def operation(self, directory, http, action='deploy', allowed=True):
        op = Operation.__new__(Operation)
        op.action = action
        op.config = {'iam_recovery_allowed': allowed, 'main_credentials': {}, 'http': {}}
        op.obj = lambda *args, **kwargs: {'keycloak_admin_user': 'admin', 'keycloak_admin_password': 'fixture'}
        op.commands = types.SimpleNamespace(environment=REFERENCE, work=Path(directory))
        op.repair_iam_admin = Mock()
        return op

    def test_healthy_admin_does_not_repair_even_with_zero_realm_roles(self):
        with tempfile.TemporaryDirectory() as directory:
            http = Mock()
            http.post.return_value = self.response(200, {'access_token': self.token()})
            http.get.return_value = self.response(200, {'realm': 'master'})
            op = self.operation(directory, http)
            with patch('reference_first_run.FirstRun.http_client', return_value=http):
                self.assertIs(op.iam_collector(), op.iam_collector())
            op.repair_iam_admin.assert_not_called()
            self.assertEqual(http.post.call_count, 1)
            self.assertEqual(http.get.call_count, 1)

    def test_repair_requires_authorization_and_observed_admin_rejection(self):
        for status, action, allowed, should_repair in [(401, 'deploy', True, True),
                (403, 'deploy', False, False), (401, 'reapply', True, False), (500, 'deploy', True, False)]:
            with self.subTest(status=status, action=action, allowed=allowed), tempfile.TemporaryDirectory() as directory:
                http = Mock()
                http.post.return_value = self.response(200, {'access_token': self.token()})
                http.get.side_effect = [self.response(status), self.response(200, {'realm': 'master'})]
                op = self.operation(directory, http, action, allowed)
                with patch('reference_first_run.FirstRun.http_client', return_value=http):
                    if should_repair:
                        op.iam_collector()
                        op.repair_iam_admin.assert_called_once()
                        self.assertEqual(http.post.call_count, 2)
                    else:
                        with self.assertRaises(ValueError): op.iam_collector()
                        op.repair_iam_admin.assert_not_called()

    def test_temporary_tokens_are_removed_on_success_and_failure(self):
        from esignet_operation import execute
        for fails in (False, True):
            with self.subTest(fails=fails), tempfile.TemporaryDirectory() as directory:
                token = Path(directory)/'token';token.write_text('fixture')
                operation = types.SimpleNamespace(_iam_token_paths=[token], run=Mock())
                if fails: operation.run.side_effect = ValueError('fixture failure')
                else: operation.run.return_value = {'applied': False}
                with patch('esignet_operation.Operation', return_value=operation):
                    if fails:
                        with self.assertRaises(ValueError): execute('deploy', {}, object())
                    else: execute('deploy', {}, object())
                self.assertFalse(token.exists())


class Presence(unittest.TestCase):
    def setUp(self):
        self.labels = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': REFERENCE + '-sandbox-kit'}
        self.ns = {'metadata': {'name': 'esignet', 'uid': 'namespace-generation', 'labels': self.labels}}
        self.owners = {('kubernetes_namespace_v1', 'esignet'): 'namespace-generation'}

    def test_absent_and_drift_are_distinct(self):
        self.assertEqual(classify_presence({}, set(), None, [], REFERENCE), 'absent')
        self.assertEqual(classify_presence(self.owners, set(), None, [], REFERENCE), 'drifted')

    def test_namespace_labels_never_authorize_adoption(self):
        self.assertEqual(classify_presence({}, set(), self.ns, [], REFERENCE), 'foreign')
        wrong = copy.deepcopy(self.ns); wrong['metadata']['uid'] = 'other'
        self.assertEqual(classify_presence(self.owners, set(), wrong, [], REFERENCE), 'foreign')
        wrong = copy.deepcopy(self.ns); wrong['metadata']['labels'] = {}
        self.assertEqual(classify_presence(self.owners, set(), wrong, [], REFERENCE), 'foreign')

    def test_owned_retained_partial_and_complete_are_distinct(self):
        for releases, expected in [(set(), 'retained_owned'), ({'esignet'}, 'partial_owned'), (RELEASES, 'present_owned')]:
            objects = [{'kind': 'Secret', 'type': 'helm.sh/release.v1', 'metadata': {'labels': {'owner': 'helm', 'name': name}}} for name in releases]
            self.assertEqual(classify_presence(self.owners, releases, self.ns, objects, REFERENCE), expected)
        self.assertEqual(classify_presence(self.owners, RELEASES, self.ns, [], REFERENCE), 'drifted')

    def test_unknown_resource_and_unknown_helm_release_block(self):
        obj = {'kind': 'Secret', 'metadata': {'name': 'unmanaged', 'labels': {}}}
        self.assertEqual(classify_presence(self.owners, RELEASES, self.ns, [obj], REFERENCE), 'foreign')
        obj = {'kind': 'Secret', 'type': 'helm.sh/release.v1', 'metadata': {'labels': {'owner': 'helm', 'name': 'foreign-release'}}}
        self.assertEqual(classify_presence(self.owners, RELEASES, self.ns, [obj], REFERENCE), 'foreign')

    def test_namespace_controller_defaults_need_matching_cluster_references(self):
        objects = [
            {'apiVersion': 'v1', 'kind': 'ConfigMap',
             'metadata': {'name': name, 'namespace': 'esignet'}, 'data': {'ca.crt': 'cluster-ca'}}
            for name in ('kube-root-ca.crt', 'istio-ca-root-cert')]
        objects.append({'apiVersion': 'v1', 'kind': 'ServiceAccount',
                        'metadata': {'name': 'default', 'namespace': 'esignet'}})
        references = {(o['kind'], o['metadata']['name']): copy.deepcopy(o) for o in objects}
        for o in references.values(): o['metadata']['namespace'] = 'default'
        classify = lambda rows, refs: classify_presence(self.owners, set(), self.ns, rows, REFERENCE, refs)
        self.assertEqual(classify(objects, references), 'retained_owned')
        self.assertEqual(classify(objects, {}), 'foreign')
        changed = copy.deepcopy(objects); changed[0]['data']['ca.crt'] = 'untrusted-ca'
        self.assertEqual(classify(changed, references), 'foreign')
        changed = copy.deepcopy(objects); changed[2]['imagePullSecrets'] = [{'name': 'foreign'}]
        self.assertEqual(classify(changed, references), 'foreign')
        changed = copy.deepcopy(objects); changed[2]['metadata']['annotations'] = {'eks.amazonaws.com/role-arn': 'foreign'}
        self.assertEqual(classify(changed, references), 'foreign')
        changed = copy.deepcopy(objects); changed[0]['metadata']['labels'] = self.labels
        self.assertEqual(classify(changed, references), 'foreign')

    def test_retained_pvc_missing_or_uid_changed_is_drift(self):
        owners = dict(self.owners, **{})
        owners[('kubernetes_persistent_volume_claim_v1', 'kit-esignet-signing')] = 'original-pvc'
        self.assertEqual(classify_presence(owners, set(), self.ns, [], REFERENCE), 'drifted')
        obj = {'kind': 'PersistentVolumeClaim', 'metadata': {'name': 'kit-esignet-signing', 'uid': 'replacement', 'labels': self.labels}}
        self.assertEqual(classify_presence(owners, set(), self.ns, [obj], REFERENCE), 'drifted')

    def test_typed_manifest_matches_the_owned_route_and_detects_drift(self):
        route = {'apiVersion': 'networking.istio.io/v1alpha3', 'kind': 'VirtualService',
                 'metadata': {'name': 'kit-esignet', 'namespace': 'esignet', 'labels': self.labels},
                 'spec': {'hosts': ['esignet.example'], 'http': [{'route': []}]}}
        state = {'lineage': 'original', 'outputs': {'contract': {'value': {'environment_id': REFERENCE,
                 'state_keys': {'mosip': 'environments/' + REFERENCE + '/mosip/terraform.tfstate'}}}},
                 'resources': [{'mode': 'managed', 'module': 'module.esignet[0]', 'type': 'kubernetes_manifest',
                                'instances': [{'attributes': {'manifest': {'type': ['object', {}], 'value': route}}}]}]}
        owners, releases = state_inventory(state, REFERENCE, 'original')
        owners.update(self.owners)
        live = copy.deepcopy(route); live['metadata']['uid'] = 'route-uid'
        live['apiVersion'] = 'networking.istio.io/v1'
        self.assertEqual(classify_presence(owners, releases, self.ns, [live], REFERENCE), 'retained_owned')
        live['spec']['hosts'] = ['other.example']
        self.assertEqual(classify_presence(owners, releases, self.ns, [live], REFERENCE), 'drifted')
        live = copy.deepcopy(route); live['metadata']['ownerReferences'] = [{'name': 'other'}]
        self.assertEqual(classify_presence(owners, releases, self.ns, [live], REFERENCE), 'drifted')
        gateway = {'apiVersion': 'networking.istio.io/v1alpha3', 'kind': 'Gateway',
                   'metadata': {'name': 'kit-esignet-gateway', 'namespace': 'esignet', 'labels': self.labels},
                   'spec': {'selector': {'istio': 'ingressgateway'}}}
        state['resources'].append({'mode': 'managed', 'module': 'module.esignet[0]', 'type': 'kubernetes_manifest',
                                   'instances': [{'attributes': {'manifest': {'type': ['object', {}], 'value': gateway}}}]})
        owners, releases = state_inventory(state, REFERENCE, 'original'); owners.update(self.owners)
        self.assertEqual(classify_presence(owners, releases, self.ns, [route, gateway], REFERENCE), 'retained_owned')
        gateway = copy.deepcopy(gateway); gateway['spec']['selector']['istio'] = 'other'
        self.assertEqual(classify_presence(owners, releases, self.ns, [route, gateway], REFERENCE), 'drifted')

    def test_state_must_be_the_existing_mosip_lineage(self):
        state = {'lineage': 'original', 'outputs': {'contract': {'value': {'environment_id': REFERENCE,
                  'state_keys': {'mosip': 'environments/' + REFERENCE + '/mosip/terraform.tfstate'}}}}, 'resources': []}
        self.assertEqual(state_inventory(state, REFERENCE, 'original'), ({}, set()))
        with self.assertRaises(ValueError): state_inventory(state, REFERENCE, 'another')
        state['outputs']['contract']['value']['environment_id'] = 'other'
        with self.assertRaises(ValueError): state_inventory(state, REFERENCE, 'original')


class PhasePolicy(unittest.TestCase):
    def test_selection_integration_uses_only_existing_profile_owners(self):
        environment = 'hackathon-small'
        for scope, targets in (
                ('shared_releases', integration_targets({'capability': {'name': 'esignet', 'phase': 'integration',
                  'integration_scope': 'shared_releases'}}, environment)),
                ('shared_artifact_copies', selected_artifact_copy_targets())):
            review = {'capability': {'name': 'esignet', 'phase': 'integration', 'integration_scope': scope}}
            self.assertEqual(integration_targets(review, environment), targets)
            plan = {'complete': False, 'applyable': True,
                    'resource_changes': [change(address, ['update']) for address in targets]}
            if scope == 'shared_releases':
                assert_plan(plan, targets, environment=environment, integration_plan_targets=targets)
                assert_phase_plan(plan, 'integration', environment)
                with self.assertRaises(ValueError): assert_phase_plan(plan, 'integration', REFERENCE)
                with self.assertRaises(ValueError):
                    assert_plan(plan, targets, environment=REFERENCE, integration_plan_targets=targets)
            else:
                self.assertEqual(len(targets), 10)
            with self.assertRaises(ValueError):
                integration_targets(dict(review, plan_targets=['module.unrelated']), environment)
        with self.assertRaises(ValueError):
            integration_targets({'capability': {'name': 'esignet', 'phase': 'integration',
                                 'integration_scope': 'resident_artifact_copy'}}, environment)

    def test_artifact_copy_scope_can_only_add_the_pinned_wrapper_url(self):
        for group, scope, count in [('common_copies', 'shared_artifact_copies', 18),
                                    ('resident_copies', 'resident_artifact_copy', 1)]:
            targets = artifact_copy_targets(group)
            self.assertEqual(len(targets), count)
            self.assertEqual(integration_targets({'capability': {'name': 'esignet', 'phase': 'integration',
                             'integration_scope': scope}}), targets)
            metadata = [{'name': 'artifactory-share', 'namespace': 'abis' if group == 'common_copies' else 'resident',
                         'uid': 'retained-copy', 'labels': {'created-by-sandbox-kit': 'true'}}]
            old = {'metadata': metadata, 'data': {'existing': 'unchanged'}, 'binary_data': {}}
            new = copy.deepcopy(old); new['data'][WRAPPER_KEY] = WRAPPER_URL
            row = change(targets[0], ['update'], 'kubernetes_config_map_v1', old, new)
            plan = {'complete': False, 'applyable': True, 'resource_changes': [row]}
            assert_plan(plan, [row['address']], integration_plan_targets=targets)
            assert_phase_plan(plan, 'integration')
            mutations = [lambda r: r['change']['after']['data'].update(existing='changed'),
                         lambda r: r['change']['after']['data'].update(**{WRAPPER_KEY: 'https://foreign.invalid'}),
                         lambda r: r['change']['after']['metadata'][0].update(uid='replacement'),
                         lambda r: r['change']['after']['metadata'][0].update(namespace='foreign'),
                         lambda r: r['change']['after'].update(immutable=True),
                         lambda r: r['change']['after'].update(binary_data={'unexpected': 'data'}),
                         lambda r: r['change']['after'].update(data=None)]
            for mutate in mutations:
                broken = copy.deepcopy(plan); mutate(broken['resource_changes'][0])
                with self.assertRaises(ValueError): assert_plan(broken, [row['address']], integration_plan_targets=targets)
            secret = change(targets[0], ['update'], 'kubernetes_secret_v1', old, new)
            with self.assertRaises(ValueError):
                assert_plan(dict(plan, resource_changes=[secret]), [secret['address']], integration_plan_targets=targets)

    def test_partial_integration_is_explicit_and_cannot_change_other_owners(self):
        review = {'capability': {'name': 'esignet', 'phase': 'integration', 'integration_scope': 'shared_releases'}}
        targets = integration_targets(review)
        self.assertEqual(set(targets), INTEGRATION_TARGETS)
        plan = {'complete': False, 'applyable': True, 'resource_changes': [change(a, ['update']) for a in targets]}
        assert_plan(plan, targets, integration_plan_targets=targets)
        with patch('esignet_lifecycle.SELECTED_PLAN', KIT/'missing-selected-plan.json'):
            assert_plan(plan, targets, integration_plan_targets=targets)
        with self.assertRaises(ValueError): assert_plan(plan, targets)
        for actions in (['create'], ['delete'], ['delete', 'create']):
            broken = copy.deepcopy(plan); broken['resource_changes'][0]['change']['actions'] = actions
            with self.assertRaises(ValueError): assert_plan(broken, targets, integration_plan_targets=targets)
        for key in ('errored', 'applyable'):
            broken = dict(plan, **{key: key == 'errored'})
            with self.assertRaises(ValueError): assert_plan(broken, targets, integration_plan_targets=targets)
        other = change('module.esignet[0].kubernetes_secret_v1.application', ['update'], 'kubernetes_secret_v1')
        broken = dict(plan, resource_changes=plan['resource_changes'] + [other])
        with self.assertRaises(ValueError): assert_plan(broken, targets + [other['address']], integration_plan_targets=targets)
        for phase in ('storage', 'database', 'dependencies', 'services', 'partner', 'verify'):
            wrong = copy.deepcopy(review); wrong['capability']['phase'] = phase
            with self.assertRaises(ValueError): integration_targets(wrong)
        with self.assertRaises(ValueError): integration_targets(dict(review, plan_targets=['arbitrary']))
        with self.assertRaises(ValueError): integration_targets({'plan_targets': targets})

    def test_unrelated_existing_owners_cannot_change(self):
        row = change('module.applications[0].module.ida_auth.helm_release.application', ['update'])
        for phase in ('storage', 'integration', 'database', 'services', 'partner', 'dependencies', 'verify'):
            with self.subTest(phase=phase), self.assertRaises(ValueError): assert_phase_plan({'resource_changes': [row]}, phase)

    def test_no_compute_deletion_or_replacement_even_in_services(self):
        for kind, actions in [('aws_instance', ['create']), ('aws_instance', ['update']), ('helm_release', ['delete', 'create'])]:
            row = change('module.esignet[0].module.backend[0].helm_release.application', actions, kind)
            with self.subTest(kind=kind, actions=actions), self.assertRaises(ValueError): assert_phase_plan({'resource_changes': [row]}, 'services')

    def test_storage_cannot_start_workloads_and_initializers_are_isolated(self):
        row = change('module.esignet[0].module.backend[0].helm_release.application', ['create'])
        with self.assertRaises(ValueError): assert_phase_plan({'resource_changes': [row]}, 'storage')
        db = change(INITIALIZER['database'], ['create'])
        assert_phase_plan({'resource_changes': [db]}, 'database')
        with self.assertRaises(ValueError): assert_phase_plan({'resource_changes': [db, row]}, 'database')
        with self.assertRaises(ValueError): assert_phase_plan({'resource_changes': [db]}, 'partner')

    def test_initializer_scope_is_not_left_enabled_on_failure(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                with initializer_scope('database'):
                    self.assertEqual(os.environ['KIT_ESIGNET_INITIALIZATION'], 'database')
                    raise RuntimeError('interrupted')
            self.assertNotIn('KIT_ESIGNET_INITIALIZATION', os.environ)

    def test_only_missing_application_credentials_can_be_completed(self):
        meta = [{'namespace': 'esignet', 'name': 'kit-esignet-application'}]
        old = {'softhsm.kernel.pin': 'retained', 'mosip.ida.client.secret': 'retained'}
        new = dict(old, **{'mosip.esignet.misp.key': 'issued-key'})
        row = change('module.esignet[0].kubernetes_secret_v1.application', ['update'], 'kubernetes_secret_v1',
                     {'metadata': meta, 'data': {'SPRING_APPLICATION_JSON': json.dumps(old)}},
                     {'metadata': meta, 'data': {'SPRING_APPLICATION_JSON': json.dumps(new)}})
        protect_retained({'resource_changes': [row]})
        assert_phase_plan({'resource_changes': [row]}, 'integration')
        new['softhsm.kernel.pin'] = 'changed'
        row['change']['after']['data']['SPRING_APPLICATION_JSON'] = json.dumps(new)
        with self.assertRaises(ValueError): protect_retained({'resource_changes': [row]})

    def test_dispatcher_routes_capability_and_rejects_mixed_stages(self):
        review = {'capability': {'name': 'esignet', 'phase': 'storage'}}
        commands = object()
        with patch('esignet_operation.execute', return_value={'delegated': True}) as call:
            self.assertEqual(run_stages('inspect', {'mosip': review}, commands), {'delegated': True})
            call.assert_called_once_with('inspect', review, commands)
            with self.assertRaises(ValueError): run_stages('deploy', {'platform': {}, 'mosip': review}, commands)

    def test_paused_inspection_makes_no_kubernetes_or_state_call(self):
        operation = Operation.__new__(Operation)
        operation.config = {'guard': {}}
        operation.review = {}
        operation.commands = types.SimpleNamespace(invoke=lambda *a, **k: self.fail('State or Kubernetes called while paused'))
        operation.phase = 'storage'
        with patch('destroy_guard.check_live', return_value={'inspection': {'power_state': 'paused'}}):
            result = operation.run('inspect')
            self.assertEqual(result['presence'], 'unknown_while_paused')
            self.assertFalse(result['execution_allowed'])
            with self.assertRaisesRegex(ValueError, 'resume_and_verify'): operation.run('deploy')

    def test_converged_owned_phase_does_not_reapply(self):
        operation = Operation.__new__(Operation)
        operation.phase = 'storage'; operation.commands = types.SimpleNamespace(environment=REFERENCE)
        operation.config = {'baseline_contract': {'path': 'fixture', 'sha256': 'f'*64}, 'lock': {'path': 'locked'}}
        operation.kube = object(); operation.read = lambda *a, **k: b''
        operation.inspect = lambda: {'power_state': 'running', 'presence': 'retained_owned', 'execution_allowed': True}
        decoded = {'resource_changes': [], 'variables': {
            'configuration': {'value': {'environment_id': REFERENCE, 'capabilities': {'esignet': {'enabled': True}}}},
            'esignet': {'value': {'stage': 'storage', 'lock_path': 'locked'}}}}
        operation.plan = types.SimpleNamespace(verify_binary=lambda phase: decoded, apply=lambda phase: self.fail('Converged phase was reapplied'))
        with patch('esignet_operation.ReleaseCollector'):
            result = operation.run('deploy')
        self.assertTrue(result['already_present']); self.assertFalse(result['applied'])

    def test_saved_plan_variables_must_enable_the_right_stage(self):
        decoded = {'variables': {
            'configuration': {'value': {'environment_id': REFERENCE, 'capabilities': {'esignet': {'enabled': False}}}},
            'esignet': {'value': {'stage': 'services', 'lock_path': 'locked'}}}}
        with self.assertRaises(ValueError): assert_phase_inputs(decoded, 'storage', REFERENCE, {'path': 'locked'})
        decoded['variables']['configuration']['value']['capabilities']['esignet']['enabled'] = True
        with self.assertRaises(ValueError): assert_phase_inputs(decoded, 'storage', REFERENCE, {'path': 'locked'})


class Capacity(unittest.TestCase):
    def fixture(self):
        nodes = {'items': [{'metadata': {'name': 'existing-node', 'labels': {'node-role': 'worker'}}, 'spec': {},
                            'status': {'allocatable': {'cpu': '2', 'memory': '4Gi', 'pods': '10'}}}]}
        pods = {'items': []}
        budget = {'schema_version': 1, 'lock_sha256': 'f'*64, 'includes_istio_sidecars': True, 'placement_reviewed': True,
                  'pods': [{'requests': {'cpu': '500m', 'memory': '1Gi'}}]}
        return nodes, pods, budget

    def test_existing_nodes_fit_without_capacity_mutation(self):
        args = self.fixture(); original = copy.deepcopy(args)
        self.assertEqual(admit(*args, 'f'*64), {'request_fit': True, 'additional_vms': 0, 'performance_accepted': False})
        self.assertEqual(args, original)

    def test_insufficient_resources_and_selector_mismatch_block(self):
        nodes, pods, budget = self.fixture(); budget['pods'][0]['requests']['memory'] = '8Gi'
        with self.assertRaises(ValueError): admit(nodes, pods, budget, 'f'*64)
        budget['pods'][0]['requests']['memory'] = '1Gi'; budget['pods'][0]['node_selector'] = {'node-role': 'missing'}
        with self.assertRaises(ValueError): admit(nodes, pods, budget, 'f'*64)

    def test_istio_unknown_pending_pods_and_taints_block(self):
        nodes, pods, budget = self.fixture(); budget['includes_istio_sidecars'] = False
        with self.assertRaises(ValueError): admit(nodes, pods, budget, 'f'*64)
        budget['includes_istio_sidecars'] = True
        pods['items'] = [{'spec': {}, 'status': {'phase': 'Pending'}}]
        with self.assertRaises(ValueError): admit(nodes, pods, budget, 'f'*64)
        pods['items'] = []; nodes['items'][0]['spec']['taints'] = [{'key': 'dedicated', 'value': 'other', 'effect': 'NoSchedule'}]
        with self.assertRaises(ValueError): admit(nodes, pods, budget, 'f'*64)

    def test_invalid_quantities_are_rejected(self):
        for raw in ('NaN', 'Infinity', '-1', 'wrong'):
            with self.subTest(raw=raw), self.assertRaises(ValueError): quantity(raw)

    def test_database_admission_counts_retained_esignet_pods_and_reader(self):
        nodes, pods, _ = self.fixture()
        budget = database_requirements('f'*64)
        self.assertTrue(admit(nodes, pods, budget, 'f'*64, replace_esignet=False)['request_fit'])
        pods['items'] = [{'metadata': {'namespace': 'esignet'}, 'status': {'phase': 'Running'},
                          'spec': {'nodeName': 'existing-node', 'containers': [
                              {'resources': {'requests': {'cpu': '1700m', 'memory': '1Gi'}}}]}}]
        with self.assertRaisesRegex(ValueError, 'does not fit'):
            admit(nodes, pods, budget, 'f'*64, replace_esignet=False)
        pods['items'] = []
        nodes['items'][0]['status']['allocatable']['cpu'] = '510m'
        # The Job alone fits; the additional actual SQL reader must also fit.
        with self.assertRaisesRegex(ValueError, 'does not fit'):
            admit(nodes, pods, budget, 'f'*64, replace_esignet=False)

    def test_database_capacity_failure_precedes_sql_session_or_initializer(self):
        nodes, pods, _ = self.fixture(); nodes['items'][0]['status']['allocatable']['memory'] = '128Mi'
        def obj(cluster, args):
            if args == ['get', 'namespace', 'kube-system']: return {'metadata': {'labels': {}}}
            return nodes if args == ['get', 'nodes'] else pods
        operation = Operation.__new__(Operation)
        operation.phase = 'database'; operation.config = {'baseline_contract': {'path': 'fixture', 'sha256': 'f'*64}, 'lock': {'sha256': 'f'*64}}
        operation.commands = types.SimpleNamespace(environment=REFERENCE)
        operation.inspect = lambda: {'execution_allowed': True}
        operation.read = lambda record: b'{}'
        operation.kube = types.SimpleNamespace(obj=obj)
        operation.plan = types.SimpleNamespace(verify_binary=lambda phase: {})
        def forbidden(): self.fail('SQL client session must not start before admission')
        operation.database_session = forbidden
        with patch('esignet_operation.ReleaseCollector') as release, \
                patch('esignet_operation.assert_phase_plan', return_value={'changed_owners': 1}), \
                patch('esignet_operation.assert_phase_inputs'):
            release.return_value.verify.return_value = b'{}'
            with self.assertRaisesRegex(ValueError, 'does not fit'): operation.run('deploy')

    def test_database_reader_mesh_injection_requires_a_new_budget(self):
        for labels in ({'istio-injection': 'enabled'}, {'istio.io/rev': 'revision'}):
            operation = Operation.__new__(Operation)
            operation.kube = types.SimpleNamespace(obj=lambda cluster,args: {'metadata': {'labels': labels}})
            with self.subTest(labels=labels), self.assertRaisesRegex(ValueError, 'must not inject'):
                operation.admit_database()


class DurableInitialization(unittest.TestCase):
    def database_operation(self, jobs):
        operation = Operation.__new__(Operation)
        operation.phase = 'database'; operation.commands = types.SimpleNamespace(environment=REFERENCE)
        operation.config = {'schema_contract': {}}; operation.database = object()
        operation.obj = lambda record,private=False: {'fixture': True}
        operation.version = lambda: 'fixture-version'
        operation.kube = types.SimpleNamespace(obj=lambda cluster,args: next(jobs))
        return operation

    def database_job(self, status, uid='original-job'):
        return {'metadata': {'name': 'db-esignet-init-job', 'namespace': 'esignet', 'uid': uid,
            'annotations': {'meta.helm.sh/release-name': 'postgres-init-esignet'},
            'labels': {'sandbox-kit-environment': REFERENCE + '-sandbox-kit'}}, 'status': status}

    def test_schema_verification_waits_for_actual_database_job_completion(self):
        pending = self.database_job({'active': 1})
        complete = self.database_job({'succeeded': 1, 'conditions': [{'type': 'Complete', 'status': 'True'}]})
        jobs = iter([pending, complete]); operation = self.database_operation(jobs)
        with patch('esignet_operation.time.sleep') as sleep, patch('esignet_operation.verify_database', return_value=b'verified') as verify:
            self.assertEqual(operation.verify(), b'verified')
            sleep.assert_called_once_with(5)
            verify.assert_called_once_with(operation.database, {'fixture': True}, 'fixture-version')
            with self.assertRaises(StopIteration): next(jobs)

    def test_failed_or_replaced_database_job_never_reaches_schema_verification(self):
        failed = self.database_job({'conditions': [{'type': 'Failed', 'status': 'True'}]})
        replaced = self.database_job({'succeeded': 1, 'conditions': [{'type': 'Complete', 'status': 'True'}]}, 'replacement')
        for sequence in ([failed], [self.database_job({'active': 1}), replaced]):
            operation = self.database_operation(iter(sequence))
            with self.subTest(sequence=sequence), patch('esignet_operation.time.sleep'), patch('esignet_operation.verify_database') as verify:
                with self.assertRaises(ValueError): operation.verify()
                verify.assert_not_called()

    def test_database_job_wait_is_bounded_before_schema_verification(self):
        operation = self.database_operation(iter([self.database_job({'active': 1})]))
        with patch('esignet_operation.time.monotonic', side_effect=[0, 1201]), patch('esignet_operation.verify_database') as verify:
            with self.assertRaisesRegex(ValueError, 'deadline exceeded'): operation.verify()
            verify.assert_not_called()

    def test_separate_esignet_receipt_survives_runner_restart(self):
        persisted = {}; applies = []
        class Record:
            environment = REFERENCE
            stage = 'esignet-database'
            def __init__(self, root): self.path = root/'receipt.json'
            def restore(self):
                if persisted:
                    self.path.write_bytes(persisted['raw']); self.path.chmod(0o600)
            def publish(self): persisted['raw'] = self.path.read_bytes()
        class Plan:
            def apply(self, phase): applies.append(phase)
            def verify_binary(self, phase): return {'resource_changes': []}
        def verify(): return json.dumps({'status': 'verified', 'applied_version': 'source-version'}).encode()
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {'KIT_OPERATION_GUARD': 'environment/' + REFERENCE}):
            root = Path(temp).resolve()
            first = root/'first'; first.mkdir(mode=0o700)
            result = initialize_stage('deploy', Plan(), Record(first), 'source-version', 'f'*64, lambda: True, verify)
            self.assertTrue(result['initialized']); self.assertEqual(len(applies), 1)
            second = root/'second'; second.mkdir(mode=0o700)
            result = initialize_stage('verify', Plan(), Record(second), 'source-version', 'f'*64,
                                      lambda: self.fail('Freshness must not rerun after a receipt'), verify)
            self.assertFalse(result['initialized']); self.assertEqual(len(applies), 1)

    def test_new_receipt_names_do_not_replace_baseline_receipts(self):
        commands = types.SimpleNamespace(work=Path('/private/tmp'), environment=REFERENCE)
        records = [InitializationRecord(commands, stage, 'f'*64) for stage in ('mosip', 'esignet-database', 'esignet-partner')]
        self.assertEqual(len({r.key for r in records}), 3)


if __name__ == '__main__': unittest.main()


class PartnerJobWait(unittest.TestCase):
    def operation(self, states):
        op = Operation.__new__(Operation)
        calls = []
        def call(cluster, args):
            calls.append(args)
            state = states.pop(0) if len(states) > 1 else states[0]
            if state is None: return b''
            job = {'metadata': {'uid': 'u1', 'annotations': {'meta.helm.sh/release-name': 'esignet-partner-onboarder'}}, 'status': {}}
            if state == 'running': job['status'] = {'active': 1}
            elif state == 'complete': job['status'] = {'conditions': [{'type': 'Complete', 'status': 'True'}], 'succeeded': 1}
            elif state == 'failed': job['status'] = {'conditions': [{'type': 'Failed', 'status': 'True'}]}
            elif state == 'foreign': job['metadata']['annotations'] = {}
            return json.dumps(job).encode()
        op.kube = types.SimpleNamespace(call=call)
        return op, calls

    def test_waits_for_the_running_onboarder_then_returns(self):
        op, calls = self.operation(['running', 'running', 'complete'])
        with patch('esignet_operation.time.sleep'):
            op.wait_partner_job()
        self.assertEqual(len(calls), 3)

    def test_removed_job_returns_and_failed_or_foreign_job_stops(self):
        op, _ = self.operation([None]); op.wait_partner_job()
        for state in ('failed', 'foreign'):
            op, _ = self.operation([state])
            with self.subTest(state), self.assertRaises(ValueError):
                op.wait_partner_job()


class TemporaryUserCleanup(unittest.TestCase):
    def operation(self, users, licence_ok=True):
        op = Operation.__new__(Operation)
        deleted = []
        iam = types.SimpleNamespace(_get=lambda path: users, _token=lambda: 't',
            http=types.SimpleNamespace(delete=lambda url, headers: deleted.append(url) or types.SimpleNamespace(status_code=204)))
        op.iam_collector = lambda: iam
        op.partner_database, op.kube, op.state_owners = object(), object(), {}
        folder = tempfile.TemporaryDirectory(); self.addCleanup(folder.cleanup)
        op.commands = types.SimpleNamespace(environment=REFERENCE, work=Path(folder.name))
        def licence(*args):
            if not licence_ok: raise ValueError('Native MISP key is empty or unissued')
            return {}
        return op, deleted, licence

    def test_removes_only_the_named_user_after_the_licence_is_issued(self):
        op, deleted, licence = self.operation([{'username': 'esignet-kc-mockusername', 'id': 'u-1'}])
        with patch('esignet_misp.issued_licence', licence):
            self.assertEqual(op.remove_temporary_onboarding_user(), {'temporary_iam_user_removed': True})
        self.assertEqual(len(deleted), 1); self.assertTrue(deleted[0].endswith('/realms/mosip/users/u-1'))

    def test_absent_user_ambiguous_users_and_unissued_licence(self):
        op, deleted, licence = self.operation([])
        with patch('esignet_misp.issued_licence', licence):
            self.assertEqual(op.remove_temporary_onboarding_user(), {'temporary_iam_user_removed': False})
        for users, ok in (([{'username': 'esignet-kc-mockusername', 'id': 'a'}, {'username': 'esignet-kc-mockusername', 'id': 'b'}], True),
                          ([{'username': 'someone-else', 'id': 'a'}], True),
                          ([{'username': 'esignet-kc-mockusername', 'id': 'a'}], False)):
            op, deleted, licence = self.operation(users, ok)
            with self.subTest(users=users, ok=ok), patch('esignet_misp.issued_licence', licence), self.assertRaises(ValueError):
                op.remove_temporary_onboarding_user()
            self.assertEqual(deleted, [])


class ConfigConsumerRefresh(unittest.TestCase):
    def operation(self, phase='services', config_start='2026-11-11T07:00:00Z', ida_start='2026-11-10T23:30:00Z', config_running=True):
        op = Operation.__new__(Operation)
        op.phase = phase
        calls, invoked = [], []
        def obj(cluster, args):
            namespace = args[args.index('-n')+1]
            if args[1] == 'deployments':
                return {'items': [{'metadata': {'name': namespace+'-app'}, 'spec': {'selector': {'matchLabels': {'app': namespace}}}}]}
            if namespace == 'config-server':
                return {'items': [{'status': {'phase': 'Running' if config_running else 'Pending', 'startTime': config_start}}]}
            start = ida_start if namespace == 'ida' else config_start
            return {'items': [{'status': {'phase': 'Running', 'startTime': start}}]}
        op.kube = types.SimpleNamespace(obj=obj, call=lambda c, a: calls.append(a), kubectl='/k', kubeconfigs={'main': {'path': '/main'}})
        folder = tempfile.TemporaryDirectory(); self.addCleanup(folder.cleanup)
        op.commands = types.SimpleNamespace(environment=REFERENCE, work=Path(folder.name), invoke=lambda phase, argv, timeout=None: invoked.append(argv))
        return op, calls, invoked

    def test_restarts_only_consumers_started_before_the_config_server(self):
        op, calls, invoked = self.operation()
        result = op.refresh_config_consumers()
        self.assertEqual(result['restarted'], ['ida/ida-app'])
        self.assertEqual(calls, [['rollout', 'restart', 'deployment/ida-app', '-n', 'ida']])
        self.assertEqual(len(invoked), 1)

    def test_pms_is_restarted_when_it_predates_esignet(self):
        op, calls, _ = self.operation()
        original = op.kube.obj
        def obj(cluster, args):
            namespace = args[args.index('-n')+1]
            if namespace == 'esignet' and args[1] == 'pods':
                return {'items': [{'status': {'phase': 'Running', 'startTime': '2026-11-11T08:00:00Z'}}]}
            return original(cluster, args)
        op.kube.obj = obj
        self.assertEqual(op.refresh_config_consumers()['restarted'], ['ida/ida-app', 'pms/pms-app'])

    def test_other_phases_and_fresh_consumers_change_nothing(self):
        op, calls, _ = self.operation(phase='bootstrap')
        self.assertIsNone(op.refresh_config_consumers()); self.assertEqual(calls, [])
        op, calls, _ = self.operation(ida_start='2026-11-11T07:05:00Z')
        self.assertEqual(op.refresh_config_consumers()['restarted'], []); self.assertEqual(calls, [])
        op, calls, _ = self.operation(config_running=False)
        with self.assertRaises(ValueError): op.refresh_config_consumers()

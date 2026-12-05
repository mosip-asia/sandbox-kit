"""Bootstrap retries must preserve Rancher's reconciled downstream agent features."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from rancher_integration import HOST, reconcile_import, recover_agent_features
from test_rancher_import import HTTP, Response
import kit_environments as ke

REFERENCE = ke.reference()['id']
import test_rancher_import as fixtures

LABELS = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': REFERENCE + '-sandbox-kit'}
FEATURES = {'multi-cluster-management-agent': True, 'multi-cluster-management': False, 'fleet': False}


def agent(enabled=True):
    env = [{'name': 'CATTLE_SERVER', 'value': HOST}]
    if enabled:
        env.append({'name': 'CATTLE_FEATURES', 'value': 'fleet=false,multi-cluster-management=false,multi-cluster-management-agent=true'})
    return {'kind': 'Deployment', 'metadata': {'name': 'cattle-cluster-agent', 'namespace': 'cattle-system', 'uid': 'main-uid', 'labels': LABELS.copy()},
            'spec': {'template': {'spec': {'containers': [{'name': 'cluster-register', 'env': env}]}}}}


class AgentOwnership(unittest.TestCase):
    def fixture(self):
        objects, lock, registration = fixtures.RancherImport().fixture()
        registration = dict(registration, cluster_name=REFERENCE)
        http = HTTP(objects)
        original = http.get
        def get(url, **kwargs):
            if '/v3/import/' in url: return original(url, **kwargs)
            return Response({'id': 'c-fixture', 'name': REFERENCE, 'state': 'active', 'labels': LABELS,
                             'agentFeatures': FEATURES, 'annotations': {'keep': 'value'}})
        http.get = get
        return http, lock, registration

    def test_retry_never_reapplies_bootstrap_over_controller_managed_agent(self):
        http, lock, registration = self.fixture(); applied = []
        # The actual bootstrap manifest omits CATTLE_FEATURES. A second apply
        # would replace the controller's last-applied env and disable MCM.
        self.assertNotIn('CATTLE_FEATURES', json.dumps(http.manifest))
        for _ in range(2):
            result = reconcile_import(http, 'private-token', registration, lock, applied.append,
                                      lambda *args: None, json.loads, read_agent=lambda: agent())
            self.assertTrue(result['rancher_cluster_active'])
        self.assertEqual(applied, [])

    def test_observed_missing_feature_fails_before_any_bootstrap_mutation(self):
        http, lock, registration = self.fixture(); applied = []
        with self.assertRaisesRegex(ValueError, 'features were removed'):
            reconcile_import(http, 'private-token', registration, lock, applied.append,
                             lambda *args: None, json.loads, read_agent=lambda: agent(False))
        self.assertEqual(applied, [])

    def test_existing_unowned_agent_is_never_overwritten(self):
        http, lock, registration = self.fixture(); value = agent(); value['metadata']['labels'] = {}
        with self.assertRaisesRegex(ValueError, 'not the owned'):
            reconcile_import(http, 'private-token', registration, lock, lambda _: self.fail('applied'),
                             lambda *args: None, json.loads, read_agent=lambda: value)

    def test_missing_previously_managed_agent_requires_inspection(self):
        http, lock, registration = self.fixture()
        with self.assertRaisesRegex(ValueError, 'Previously managed'):
            reconcile_import(http, 'private-token', registration, lock, lambda _: self.fail('applied'),
                             lambda *args: None, json.loads, read_agent=lambda: None)

    def test_repair_restores_only_controller_features_with_uid_and_env_tests(self):
        http, _, registration = self.fixture(); writes = []
        original = http.get
        def get(*args, **kwargs):
            response = original(*args, **kwargs); response.raise_for_status = lambda: None
            return response
        http.get = get
        broken = agent(False)
        result = recover_agent_features(http, 'private-token', registration, broken, 'main-uid', writes.append)
        self.assertTrue(result['controller_agent_features_restored'])
        self.assertEqual(len(writes), 1)
        operations = writes[0]
        self.assertEqual(operations[:2], [
            {'op': 'test', 'path': '/metadata/uid', 'value': 'main-uid'},
            {'op': 'test', 'path': '/spec/template/spec/containers/0/env', 'value': broken['spec']['template']['spec']['containers'][0]['env']}])
        self.assertEqual(operations[2], {'op': 'add', 'path': '/spec/template/spec/containers/0/env/-',
            'value': {'name': 'CATTLE_FEATURES', 'value': 'fleet=false,multi-cluster-management=false,multi-cluster-management-agent=true'}})
        for value, uid in [(agent(), 'main-uid'), (agent(False), 'other-uid')]:
            with self.assertRaises(ValueError):
                recover_agent_features(http, 'private-token', registration, value, uid, writes.append)
        self.assertEqual(len(writes), 1)


if __name__ == '__main__': unittest.main()

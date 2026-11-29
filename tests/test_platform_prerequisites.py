"""Offline ownership and prerequisite checks; no Kubernetes or cloud access."""
import copy
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from pin_manifest_images import mark_ownership, prepare_monitoring_crds, MONITORING_CRDS


class PlatformOwnership(unittest.TestCase):
    def crd_role_fixture(self):
        return {'kind': 'ClusterRole', 'metadata': {'name': 'rancher-monitoring-crd-manager'},
                'rules': [{'apiGroups': ['apiextensions.k8s.io'], 'resources': ['customresourcedefinitions'],
                           'verbs': ['create', 'get', 'patch', 'delete', 'update', 'list']}]}

    def test_monitoring_readiness_preserves_the_recipe_and_checks_exact_crds(self):
        recipe = 'kubectl replace -Rf /etc/crd || kubectl create -Rf /etc/crd;'
        doc = {'kind': 'Job', 'metadata': {'name': 'rancher-monitoring-crd-create', 'namespace': 'cattle-monitoring-system'},
               'spec': {'template': {'spec': {'containers': [{'name': 'create-crds', 'command': ['/bin/sh', '-c', recipe]}]}}}}
        role = self.crd_role_fixture()
        prepare_monitoring_crds([doc, role], 'sandboxkit');command = doc['spec']['template']['spec']['containers'][0]['command'][2]
        self.assertTrue(command.startswith('set -eu\n'))
        self.assertIn(recipe, command)
        self.assertTrue(all('crd/' + name in command for name in MONITORING_CRDS))
        self.assertIn('--timeout=300s', command)
        self.assertIn('sandbox-kit-environment=sandboxkit-sandbox-kit', command)
        self.assertIn('watch', role['rules'][0]['verbs'])
        self.assertEqual(role['rules'][0]['resources'], ['customresourcedefinitions'])
        prepare_monitoring_crds([doc, role], 'sandboxkit')
        self.assertEqual(doc['spec']['template']['spec']['containers'][0]['command'][2], command)
        with self.assertRaises(ValueError):
            prepare_monitoring_crds([doc, role], 'other')

    def test_missing_or_unexpected_crd_bootstrap_cannot_report_success(self):
        with self.assertRaises(ValueError):
            prepare_monitoring_crds([], 'sandboxkit')
        doc = {'kind': 'Job', 'metadata': {'name': 'rancher-monitoring-crd-create', 'namespace': 'cattle-monitoring-system'},
               'spec': {'template': {'spec': {'containers': [{'name': 'create-crds', 'command': ['/bin/sh', '-c', 'true']}]}}}}
        with self.assertRaises(ValueError):
            prepare_monitoring_crds([doc, self.crd_role_fixture()], 'sandboxkit')

    def test_job_and_cronjob_children_keep_the_environment_owner(self):
        docs = [
            {'kind': 'Job', 'metadata': {'name': 'init'}, 'spec': {'template': {'metadata': {'labels': {'app': 'init'}}}}},
            {'kind': 'CronJob', 'metadata': {'name': 'refresh'},
             'spec': {'jobTemplate': {'spec': {'template': {}}}}},
        ]
        self.assertEqual(mark_ownership(docs, 'sandboxkit'), 2)
        metadata = [docs[0]['metadata'], docs[0]['spec']['template']['metadata'],
                    docs[1]['metadata'], docs[1]['spec']['jobTemplate']['metadata'],
                    docs[1]['spec']['jobTemplate']['spec']['template']['metadata']]
        self.assertTrue(all(x['labels']['sandbox-kit-environment'] == 'sandboxkit-sandbox-kit' for x in metadata))
        self.assertEqual(docs[0]['spec']['template']['metadata']['labels']['app'], 'init')

    def test_existing_different_environment_is_rejected(self):
        for field in ['created-by-sandbox-kit', 'sandbox-kit-environment']:
            doc = {'kind': 'Service', 'metadata': {'labels': {field: 'other'}}}
            with self.assertRaises(ValueError):
                mark_ownership([doc], 'sandboxkit')

    def test_list_resources_are_marked_without_altering_config_or_crd_schemas(self):
        data = {'metadata': {'labels': {'sandbox-kit-environment': 'literal-app-data'}}}
        docs = [{'kind': 'List', 'items': [{'kind': 'ConfigMap', 'data': copy.deepcopy(data)},
                                          {'kind': 'CustomResourceDefinition', 'spec': copy.deepcopy(data)}]}]
        self.assertEqual(mark_ownership(docs, 'sandboxkit'), 2)
        self.assertEqual(docs[0]['items'][0]['data'], data)
        self.assertEqual(docs[0]['items'][1]['spec'], data)

    def test_null_labels_are_supported_but_invalid_label_types_are_rejected(self):
        doc = {'kind': 'Service', 'metadata': {'labels': None}}
        mark_ownership([doc], 'sandboxkit')
        self.assertEqual(doc['metadata']['labels']['created-by-sandbox-kit'], 'true')
        with self.assertRaises(ValueError):
            mark_ownership([{'kind': 'Service', 'metadata': {'labels': ['invalid']}}], 'sandboxkit')

    def test_shared_and_malformed_environment_ids_are_rejected(self):
        for environment in ['shared', '', 'a/other', 'UPPER', 'a' * 64]:
            with self.assertRaises(ValueError):
                mark_ownership([], environment)


if __name__ == '__main__':
    unittest.main()

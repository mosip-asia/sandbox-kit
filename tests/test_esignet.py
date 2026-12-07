"""Optional eSignet composition, native renders and lifecycle safety."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import shutil
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/implementation'), str(KIT / 'scripts/operations')]
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from build_esignet_inputs import compile_esignet, sources, SERVICES, INITIALIZERS, extended_lock
from esignet_contract import capability, scope, assert_configuration
from esignet_lifecycle import protect_retained, protect_initializers, is_disable_delete, initialization_handoff
from reference_runtime import assert_plan
from pin_manifest_images import pin_images, prepare_bootstrap, prepare_esignet_retention, prepare_esignet_namespace
from render_reference_charts import documents
from verify_effective_manifests import inspect


def fixture():
    config = {'profile': 'rdi-reference', 'environment': 'sandboxkit',
              'domain': 'sandboxkit.sandbox.fixture.invalid', 'cluster_id': 'offline-fixture',
              'offline_fixture': True, 'workload_values': {}, 'capabilities': {'esignet': {'enabled': True}}}
    credentials = {'redis_password': 'F'*32, 'db_user_password': 'F'*32, 'hsm_pin': '12345678',
                   'minio_root_user': 'fixture', 'minio_root_password': 'F'*32,
                   'application_properties': {k: 'fixture' for k in ['mosip.esignet.misp.key', 'mosip.ida.client.secret',
                                                                   'esignet.captcha.site.key', 'esignet.captcha.secret.key']}}
    return config, credentials, json.loads((KIT / 'upstream-lock.json').read_bytes()), json.loads((KIT / 'terraform/esignet-lock.json').read_bytes()), KIT / 'private/upstream-artifacts'


class Capability(unittest.TestCase):
    def test_existing_configs_remain_off_and_invalid_settings_fail(self):
        self.assertFalse(capability({}))
        for value in [True, 'true', {'enabled': 'false'}, {'enabled': True, 'backend': 'mock'}]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                capability({'capabilities': {'esignet': value}})
        with self.assertRaises(ValueError):
            scope({'esignet': {'deployment': True, 'integration': True, 'backend': 'mock', 'domain': 'test.invalid'}})

    def test_disabled_needs_no_addon_artifacts_and_preserves_baseline(self):
        c, _, b, _, _ = fixture(); c['capabilities']['esignet']['enabled'] = False
        result = compile_esignet(c, {}, b, {}, Path('/missing'))
        self.assertEqual(result, {'enabled': False, 'inputs': {}, 'retained': {}, 'lock': b})

    def test_source_manifest_is_exact_and_versioned(self):
        _, _, b, s, _ = fixture()
        self.assertEqual(s['baseline_lock_sha256'], hashlib.sha256((KIT / 'upstream-lock.json').read_bytes()).hexdigest())
        self.assertEqual(len(sources(s)), 22)
        broken = copy.deepcopy(s); broken['source_manifest_sha256'] = '0'*64
        with self.assertRaises(ValueError): sources(broken)

    def test_domain_configuration_must_match_the_extended_lock(self):
        c, _, b, s, _ = fixture()
        lock = extended_lock(b, s, c, s['images'])
        self.assertTrue(assert_configuration(c, lock))
        c['domain'] = 'other.invalid'
        with self.assertRaises(ValueError): assert_configuration(c, lock)

    def test_extended_lock_preserves_all_existing_packages_and_sources(self):
        c, _, b, s, _ = fixture(); before = copy.deepcopy(b)
        result = extended_lock(b, s, c, s['images'])
        self.assertEqual(b, before)
        for old in b['charts']:
            new, = [r for r in result['charts'] if r['sha256'] == old['sha256']]
            for key in old:
                if key != 'uses': self.assertEqual(old[key], new[key])
            self.assertTrue(all(u in new['uses'] for u in old['uses']))
        self.assertEqual(result['resolved_config_data_sources'][:-1], b['resolved_config_data_sources'])
        self.assertEqual(len([r for r in result['resolved_config_data_sources'] if r['purpose'].startswith('schema:')]), 15)


class Lifecycle(unittest.TestCase):
    def change(self, address, kind, actions, before=None):
        return {'address': address, 'type': kind, 'mode': 'managed',
                'change': {'actions': actions, 'before': before or {}, 'after': {}}}

    def test_disable_can_only_delete_exact_workload_owners(self):
        row = self.change('module.esignet[0].module.backend[0].helm_release.application', 'helm_release', ['delete'],
                          {'name': 'esignet', 'namespace': 'esignet'})
        plan = {'variables': {'configuration': {'value': {'capabilities': {'esignet': {'enabled': False}}}}}, 'resource_changes': [row]}
        self.assertTrue(is_disable_delete(plan, row))
        self.assertEqual(assert_plan(plan, [row['address']]), {'owners': 1, 'disposal': False})
        for wrong in [{'name': 'keycloak', 'namespace': 'keycloak'}, {'name': 'esignet', 'namespace': 'other'}]:
            row['change']['before'] = wrong
            with self.assertRaises(ValueError): assert_plan(plan, [row['address']])
        row['change']['before'] = {'name': 'esignet', 'namespace': 'esignet'}
        plan['variables'] = {}
        with self.assertRaises(ValueError): assert_plan(plan, [row['address']])

    def test_retained_data_cannot_be_deleted_replaced_or_silently_rotated(self):
        for kind in ['kubernetes_namespace_v1', 'kubernetes_secret_v1', 'kubernetes_persistent_volume_claim_v1']:
            for actions in [['delete'], ['delete', 'create']]:
                row = self.change('module.esignet[0].'+kind+'.retained', kind, actions)
                with self.subTest(kind=kind, actions=actions), self.assertRaises(ValueError):
                    protect_retained({'resource_changes': [row]})
        row = self.change('module.esignet[0].kubernetes_secret_v1.signing_pin', 'kubernetes_secret_v1', ['update'])
        with self.assertRaises(ValueError): protect_retained({'resource_changes': [row]})

    def test_initializers_require_an_isolated_receipt_protected_create(self):
        row = self.change('module.esignet_initializers["database"].module.release.helm_release.application', 'helm_release', ['create'])
        plan = {'resource_changes': [row]}
        with self.assertRaises(ValueError): protect_initializers(plan)
        with patch.dict(os.environ, {'KIT_ESIGNET_INITIALIZATION': 'database'}):
            protect_initializers(plan)
            row['change']['actions'] = ['update']
            with self.assertRaises(ValueError): protect_initializers(plan)
            row['change']['actions'] = ['create']
            plan['resource_changes'].append(self.change('module.applications.test', 'helm_release', ['update']))
            with self.assertRaises(ValueError): protect_initializers(plan)

    def test_services_handoff_requires_independent_schema_and_iam_checks(self):
        c, _, b, s, _ = fixture(); l = extended_lock(b, s, c, s['images']); raw = json.dumps(l).encode()
        schema = {'status': 'verified', 'environment': REFERENCE, 'database': 'mosip_esignet', 'source_commit': '4a1055b70c9c1c0ec764b92c9a02d38778d5f509'}
        iam = {'status': 'verified', 'environment': REFERENCE, 'esignet_clients_verified': True}
        self.assertEqual(initialization_handoff(REFERENCE, raw, schema, iam)['lock_sha256'], hashlib.sha256(raw).hexdigest())
        schema['source_commit'] = '0'*40
        with self.assertRaises(ValueError): initialization_handoff(REFERENCE, raw, schema, iam)




if __name__ == '__main__':
    unittest.main()

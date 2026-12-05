"""Regression for the actual Rancher chart/standalone ConfigMap ownership collision."""
import json
from pathlib import Path
import sys
import unittest
KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
SELECTION_DOMAIN = ke.environment('hackathon-small')['domain']
from pin_manifest_images import prepare_rancher_config

class RancherConfigOwnership(unittest.TestCase):
    def test_chart_config_keeps_metadata_and_receives_all_locked_settings(self):
        lock = json.loads((KIT / 'upstream-lock.json').read_text())
        doc = {'kind': 'ConfigMap', 'metadata': {'name': 'rancher-config',
            'namespace': 'cattle-system', 'labels': {'app.kubernetes.io/managed-by': 'Helm'}},
            'data': {'priorityClassName': 'rancher-critical'}}
        metadata = json.loads(json.dumps(doc['metadata']))
        self.assertEqual(prepare_rancher_config([doc], lock), 1)
        self.assertEqual(doc['metadata'], metadata)
        self.assertEqual(doc['data']['priorityClassName'], 'rancher-critical')
        for key in ('fleet', 'rancher-webhook', 'rancher-provisioning-capi'):
            self.assertIn('@sha256:', doc['data'][key])
    def test_missing_or_duplicate_chart_config_is_rejected(self):
        lock = json.loads((KIT / 'upstream-lock.json').read_text())
        with self.assertRaises(ValueError): prepare_rancher_config([], lock)
        doc = {'kind': 'ConfigMap', 'metadata': {'name': 'rancher-config'}}
        with self.assertRaises(ValueError): prepare_rancher_config([doc, doc], lock)


class ScopedObservationRecovery(unittest.TestCase):
    def plan(self):
        prefix = 'module.reference[0].module.observation.'
        return {'variables': {'reference': {'value': {'stage': 'observation'}}}, 'resource_changes': [
            {'mode': 'managed', 'address': prefix+'kubernetes_config_map_v1.rancher_system_values',
             'type': 'kubernetes_config_map_v1', 'change': {'actions': ['delete'], 'before': {'metadata': [
                 {'name': 'rancher-config', 'namespace': 'cattle-system', 'uid': 'actual-fixture-uid',
                  'labels': {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': REFERENCE + '-sandbox-kit'}}]}}},
            *[{'mode': 'managed', 'address': prefix+'helm_release.'+name, 'type': 'helm_release',
               'change': {'actions': ['create']}} for name in ('rancher', 'keycloak')]]}

    def test_only_exact_owned_configmap_can_be_deleted(self):
        import copy
        from reference_runtime import assert_plan
        plan = self.plan(); addresses = [r['address'] for r in plan['resource_changes']]
        assert_plan(plan, addresses, observation_recovery=True)
        with self.assertRaises(ValueError): assert_plan(plan, addresses)
        for field, value in [('name', 'other'), ('namespace', 'default'), ('uid', '')]:
            bad = copy.deepcopy(plan); bad['resource_changes'][0]['change']['before']['metadata'][0][field] = value
            with self.assertRaises(ValueError): assert_plan(bad, addresses, observation_recovery=True)
        bad = copy.deepcopy(plan); bad['resource_changes'][0]['change']['before']['metadata'][0]['labels']['sandbox-kit-environment'] = 'shared-sandbox-kit'
        with self.assertRaises(ValueError): assert_plan(bad, addresses, observation_recovery=True)
        bad = copy.deepcopy(plan); bad['resource_changes'][1]['change']['actions'] = ['update']
        with self.assertRaises(ValueError): assert_plan(bad, addresses, observation_recovery=True)

    def test_other_resource_deletion_is_rejected(self):
        from reference_runtime import assert_plan
        plan = self.plan(); plan['resource_changes'].append({'mode':'managed','address':'extra',
            'type':'kubernetes_namespace_v1','change':{'actions':['delete']}})
        with self.assertRaises(ValueError):
            assert_plan(plan, [r['address'] for r in plan['resource_changes']], observation_recovery=True)

class GeneratedImageLocators(unittest.TestCase):
    def test_tagged_digest_is_immutable_but_bare_tag_is_rejected(self):
        sys.path.insert(0,str(KIT/'scripts/implementation'))
        from verify_effective_manifests import inspect
        lock=json.loads((KIT/'upstream-lock.json').read_text())
        row,=[r for r in lock['reference_image_manifests'] if r['image']=='rancher/fleet-agent:v0.9.2']
        pinned=row['registry']+'/'+row['repository']+':v0.9.2@'+row['linux_amd64_digest']
        doc={'apiVersion':'v1','kind':'Pod','metadata':{'name':'fleet'},'spec':{'containers':[{'name':'agent','image':pinned}]}}
        self.assertEqual(inspect([doc],lock),[])
        doc['spec']['containers'][0]['image']=pinned.split('@')[0]
        self.assertTrue(inspect([doc],lock))

class NativeGeneratedValues(unittest.TestCase):
    def test_settings_and_downstream_values_keep_rancher_as_chart_owner(self):
        import tempfile,types
        from reference_first_run import FirstRun
        with tempfile.TemporaryDirectory() as folder:
            adapter=FirstRun.__new__(FirstRun);adapter.commands=types.SimpleNamespace(work=Path(folder))
            adapter.lock=json.loads((KIT/'upstream-lock.json').read_text());state={'value':''};calls=[]
            class HTTP:
                def get(self,*args,**kw):return types.SimpleNamespace(status_code=200,json=lambda:state)
                def put(self,url,**kw):state.update(kw['json']);return types.SimpleNamespace(status_code=200)
            adapter.http=HTTP();adapter.kube=types.SimpleNamespace(call=lambda cluster,args:calls.append((cluster,args)) or b'')
            adapter.configure_rancher_generated('fixture-token')
            self.assertIn('@sha256:',state['value'])
            self.assertTrue(all(cluster=='main' for cluster,_ in calls))
            objects=json.loads((Path(folder)/'rancher-downstream-values.json').read_text())['items']
            self.assertEqual([r['kind'] for r in objects],['Namespace','ConfigMap'])
            self.assertEqual(set(objects[1]['data']),{'rancher-webhook'})
            self.assertIn('@sha256:',objects[1]['data']['rancher-webhook'])

if __name__ == '__main__': unittest.main()

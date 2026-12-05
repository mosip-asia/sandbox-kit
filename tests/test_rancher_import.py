"""Hash-bound import must verify the real cluster, agent rollout and active state."""
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT/'scripts/operations'))
from rancher_integration import reconcile_import, HOST
import kit_environments as ke

REFERENCE = ke.reference()['id']


class Response:
    status_code = 200
    def __init__(self, value): self.value = value; self.content = json.dumps(value).encode()
    def json(self): return self.value


class HTTP:
    def __init__(self, manifest, active=True): self.manifest = manifest; self.active = active
    def get(self, url, **kwargs):
        if '/v3/import/' in url: return Response(self.manifest)
        return Response({'id':'c-fixture','name':REFERENCE,'state':'active' if self.active else 'pending'})


class RancherImport(unittest.TestCase):
    def fixture(self):
        objects = [{'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':'cattle-cluster-agent','namespace':'cattle-system'},
                    'spec':{'template':{'metadata':{},'spec':{'containers':[{'name':'agent','image':'docker.io/rancher/rancher-agent:v2.8.3'}]}}}}]
        digest = 'sha256:'+'1'*64
        lock = {'reference_image_manifests':[{'image':'docker.io/rancher/rancher-agent:v2.8.3','registry':'docker.io','repository':'rancher/rancher-agent','status':'manifest_resolved','linux_amd64_digest':digest}], 'foundation_vendor_image_manifests':[]}
        registration = {'cluster_id':'c-fixture','cluster_name':REFERENCE,'import_url':HOST+'/v3/import/fixture.yaml','manifest_sha256':hashlib.sha256(json.dumps(objects).encode()).hexdigest()}
        return objects, lock, registration

    def test_initial_import_pins_images_then_requires_rollout_and_active_cluster(self):
        objects, lock, registration = self.fixture(); events=[]
        def apply(values):
            events.append('apply'); self.assertIn('@sha256:', values[0]['spec']['template']['spec']['containers'][0]['image'])
        def rollout(*args): events.append('rollout')
        for attempt in range(1):
            result = reconcile_import(HTTP(objects), 'fixture-token', registration, lock, apply, rollout, json.loads, read_agent=lambda: None)
            self.assertTrue(result['rancher_cluster_active'])
        self.assertEqual(events, ['apply','rollout'])

    def test_ready_agent_waits_for_management_cluster_state(self):
        objects,lock,registration=self.fixture();http=HTTP(objects,active=False); original=http.get;reads=[]
        def get(url,**kw):
            if '/v3/import/' not in url:
                reads.append(url)
                if len(reads)>=4:http.active=True
            return original(url,**kw)
        http.get=get
        with patch('time.sleep') as sleep:
            result=reconcile_import(http,'fixture-token',registration,lock,lambda _:None,lambda *args:None,json.loads, read_agent=lambda: None)
        self.assertTrue(result['rancher_cluster_active']);self.assertEqual(sleep.call_count,2)

    def test_changed_registration_or_inactive_cluster_cannot_pass(self):
        objects, lock, registration = self.fixture(); events=[]
        wrong = dict(registration, manifest_sha256='0'*64)
        with self.assertRaises(ValueError): reconcile_import(HTTP(objects), 'fixture-token', wrong, lock, lambda _:events.append('apply'), lambda *args:None, json.loads, read_agent=lambda: None)
        self.assertEqual(events, [])
        with patch('time.sleep'), self.assertRaises(RuntimeError): reconcile_import(HTTP(objects, active=False), 'fixture-token', registration, lock, lambda _:None, lambda *args:None, json.loads, read_agent=lambda: None)


if __name__ == '__main__': unittest.main()

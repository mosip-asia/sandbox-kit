"""Check the thin adaptations against the retained pinned Infra recipes."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from build_prerequisite_inputs import source_files, build_mesh, build_httpbin, build_global, build_logging, credentials
from collect_upstream_charts import yaml


class PrerequisiteBootstrap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = source_files()
        cls.lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        cls.config = {'environment': 'sandboxkit', 'domain': 'sandboxkit.sandbox.fixture.invalid'}

    def test_mesh_keeps_upstream_routing_and_pins_generated_images(self):
        source = yaml(self.files['utils/istio-mesh/nodeport/iop-mosip.yaml'])
        resources = build_mesh(self.files, self.config, self.lock)['resources']
        mesh = resources[0]
        self.assertEqual(mesh['spec']['meshConfig'], source['spec']['meshConfig'])
        for actual, original in zip(mesh['spec']['components']['ingressGateways'], source['spec']['components']['ingressGateways']):
            self.assertEqual(actual['k8s']['service'], original['k8s']['service'])
        self.assertEqual(mesh['spec']['values']['global']['proxy']['image'], 'proxyv2')
        self.assertRegex(mesh['spec']['values']['global']['tag'], r'^1\.22\.0@sha256:[0-9a-f]{64}$')
        job = next(r for r in resources if r['kind'] == 'Job')
        self.assertEqual(job['spec']['backoffLimit'], 0)
        command = job['spec']['template']['spec']['containers'][0]['command'][2]
        self.assertIn('set -eu', command)
        self.assertNotIn('--request-timeout', command)
        self.assertIn('timeout 15s kubectl', command)
        self.assertEqual(job['spec']['template']['spec']['securityContext']['runAsUser'], 0)
        self.assertIn('--namespace istio-system', command)
        self.assertIn('istio-ingressgateway-internal --timeout=300s', command)

    def test_missing_image_cannot_compile_the_mesh(self):
        lock = copy.deepcopy(self.lock)
        lock['reference_image_manifests'] = [r for r in lock['reference_image_manifests'] if r['image'] != 'docker.io/istio/proxyv2:1.22.0']
        with self.assertRaises(ValueError):
            build_mesh(self.files, self.config, lock)

    def test_httpbin_jobs_finish_without_injected_sidecars(self):
        resources = build_httpbin(self.files, self.config, self.lock)['resources']
        self.assertTrue(all(r['metadata']['namespace'] == 'httpbin' for r in resources))
        job = next(r for r in resources if r['kind'] == 'Job')
        self.assertEqual(job['spec']['template']['metadata']['annotations']['sidecar.istio.io/inject'], 'false')
        images = [c['image'] for r in resources if r['kind'] == 'Deployment' for c in r['spec']['template']['spec']['containers']]
        self.assertTrue(all('@sha256:' in image for image in images))

    def test_logging_keeps_payloads_and_makes_imports_repeatable(self):
        resources = build_logging(self.files, self.config, self.lock)['resources']
        data = next(r for r in resources if r['kind'] == 'ConfigMap')['data']
        self.assertEqual(json.loads(data['policy.json'])['policy']['phases']['delete']['min_age'], '3d')
        self.assertEqual(len([name for name in data if name.endswith('.ndjson')]), 5)
        job = next(r for r in resources if r['kind'] == 'Job')
        command = job['spec']['template']['spec']['containers'][0]['command'][2]
        self.assertIn('_import?overwrite=true', command)
        self.assertIn('.status == "yellow" or .status == "green"', command)
        self.assertIn('.acknowledged == true', command)
        self.assertIn('.success == true', command)
        self.assertFalse(job['spec']['template']['spec']['automountServiceAccountToken'])
        self.assertEqual(resources, build_logging(self.files, self.config, self.lock)['resources'])

    def test_global_preserves_other_hosts_and_excludes_esignet(self):
        data = build_global(self.files, self.config)
        self.assertNotIn('mosip-esignet-host', data)
        self.assertEqual(data['mosip-api-internal-host'], 'api-internal.' + self.config['domain'])
        self.assertEqual(data['mosip-version'], 'sandboxkit')

    def test_source_drift_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'source-manifest.json').write_text(json.dumps({'commit': '9b708fefbda9af5dd0b566317a2ce3b25d76dfe9', 'files_sha256': {'source.yaml': '0' * 64}}))
            (root / 'source.yaml').write_text('changed')
            with self.assertRaises(ValueError):
                source_files(root)

    def test_live_credentials_require_a_protected_environment_file(self):
        self.assertEqual(credentials(None, True), {})
        with self.assertRaises(ValueError):
            credentials(None, False)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'credentials.json'
            path.write_text(json.dumps({'grafana_admin_password': 'fixture-' + 'x' * 32}))
            path.chmod(0o600)
            self.assertEqual(set(credentials(path, False)), {'grafana_admin_password'})
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                credentials(path, False)

    @unittest.skipUnless(shutil.which('jq'), 'jq is required to exercise the exact Job response checks')
    def test_logging_job_stops_on_api_failure_and_reconciles_twice(self):
        resources = build_logging(self.files, self.config, self.lock)['resources']
        data = next(r for r in resources if r['kind'] == 'ConfigMap')['data']
        job = next(r for r in resources if r['kind'] == 'Job')
        command = job['spec']['template']['spec']['containers'][0]['command'][2]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, value in data.items():
                (root / name).write_text(value)
            (root / 'sleep').write_text('#!/bin/sh\nexit 0\n')
            (root / 'sleep').chmod(0o700)
            curl = root / 'curl'
            curl.write_text('#!' + sys.executable + '\n' + '''import os,sys,json
args=sys.argv[1:]
url=next(a for a in args if a.startswith('http://'))
failure=os.environ.get('TEST_FAILURE','')
if '/_cluster/health' in url:
 print(json.dumps({'status':'red' if failure=='health' else 'yellow'}))
elif '/_ilm/' in url or '/_index_template/' in url:
 if failure=='http':sys.exit(22)
 print(json.dumps({'acknowledged':failure!='acknowledgement'}))
elif '/api/status' in url:print('{}')
else:
 if 'overwrite=true' not in url:sys.exit(1)
 print(json.dumps({'success':failure!='import','errors':[]}))
''')
            curl.chmod(0o700)
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ['PATH'])
            # Only relocate container mount/temp paths; execute its exact shell
            # control flow and the real jq binary, with no network calls.
            local = command.replace('/inputs/', str(root) + '/').replace('/tmp/', str(root) + '/')
            for failure in ['health', 'http', 'acknowledgement', 'import', '', '']:
                with self.subTest(failure=failure or 'reconcile'):
                    result = subprocess.run(['/bin/sh', '-c', local], env=dict(env, TEST_FAILURE=failure),
                                            capture_output=True, timeout=20)
                    self.assertEqual(result.returncode == 0, failure == '')


if __name__ == '__main__':
    unittest.main()

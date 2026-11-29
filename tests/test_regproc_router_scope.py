"""Grouped stage scope preserves native startup and independent HTTP probes."""
import copy
import base64
import hashlib
import io
import json
import zipfile
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from pin_manifest_images import prepare_regproc_router_scope


class RegprocRouterScope(unittest.TestCase):
    lock = json.loads((Path(__file__).resolve().parents[1] / "upstream-lock.json").read_text())
    artifact_sha256 = json.loads((Path(__file__).resolve().parents[1] / "scripts/operations/regproc-router-scope/build.json").read_text())["artifact_sha256"]

    def deployment(self, group=2):
        return {'apiVersion': 'apps/v1', 'kind': 'Deployment',
                'metadata': {'name': 'regproc-group' + str(group), 'namespace': 'regproc'},
                'spec': {'template': {'spec': {'containers': [{
                    'name': 'regproc-group' + str(group),
                    'image': 'docker.io/mosipid/registration-processor-stage-group-' + str(group) + '@sha256:' + 'a' * 64,
                    'env': [{'name': 'JDK_JAVA_OPTIONS', 'value': '-Xmx3g'}],
                    'startupProbe': {'exec': {'command': ['/bin/bash', '-c', 'native three-stage HTTP check']}, 'failureThreshold': 30},
                    'readinessProbe': {'exec': {'command': ['/bin/bash', '-c', 'native three-stage HTTP check']}}
                }]}}}}

    def test_all_groups_get_independent_beans_without_replacing_native_startup(self):
        for group in range(1, 8):
            with self.subTest(group=group):
                doc = self.deployment(group); before = copy.deepcopy(doc); docs = [doc]
                prepare_regproc_router_scope(docs, self.lock, self.artifact_sha256)
                container = doc['spec']['template']['spec']['containers'][0]
                for key in ('image', 'command', 'args', 'startupProbe', 'readinessProbe', 'livenessProbe'):
                    self.assertEqual(container.get(key), before['spec']['template']['spec']['containers'][0].get(key))
                self.assertEqual(container['env'], before['spec']['template']['spec']['containers'][0]['env'])
                artifact = base64.b64decode(docs[1]['binaryData']['router-scope.jar'])
                root = Path(__file__).resolve().parents[1] / 'scripts/operations/regproc-router-scope'
                record = json.loads((root / 'build.json').read_text())
                self.assertEqual(hashlib.sha256(artifact).hexdigest(), record['artifact_sha256'])
                with zipfile.ZipFile(io.BytesIO(artifact)) as archive:
                    self.assertIn('io/mosip/registration/processor/core/config/', archive.namelist())
                    classes = [n for n in archive.namelist() if n.endswith('.class')]
                    self.assertEqual(classes, ['io/mosip/registration/processor/core/config/KitRegprocRouterScope.class'])
                    self.assertEqual(archive.read('META-INF/kit-source/KitRegprocRouterScope.java'), (root / 'KitRegprocRouterScope.java').read_bytes())
                self.assertEqual(docs[1]['metadata']['name'], 'kit-regproc-group' + str(group) + '-router-scope')
                retained = copy.deepcopy(docs); prepare_regproc_router_scope(docs, self.lock, self.artifact_sha256)
                self.assertEqual(docs, retained)

    def test_other_namespace_and_unpinned_image_are_rejected(self):
        for field in ('namespace', 'image'):
            doc = self.deployment()
            if field == 'namespace': doc['metadata']['namespace'] = 'other'
            else: doc['spec']['template']['spec']['containers'][0]['image'] = 'mosipid/registration-processor-stage-group-2:latest'
            with self.subTest(field=field), self.assertRaises(ValueError): prepare_regproc_router_scope([doc], self.lock, self.artifact_sha256)

    def test_another_registration_revision_requires_new_patch_review(self):
        lock = copy.deepcopy(self.lock)
        next(r for r in lock['resolved_config_data_sources'] if r['purpose'] == 'schema:mosip_regprc')['commit'] = 'b' * 40
        with self.assertRaises(ValueError): prepare_regproc_router_scope([self.deployment()], lock, self.artifact_sha256)

    def test_unreviewed_artifact_digest_is_rejected(self):
        with self.assertRaises(ValueError): prepare_regproc_router_scope([self.deployment()], self.lock, 'b' * 64)

    def test_helm_default_namespace_is_preserved(self):
        doc = self.deployment(); doc['metadata'].pop('namespace')
        docs = [doc]; prepare_regproc_router_scope(docs, self.lock, self.artifact_sha256)
        self.assertNotIn('namespace', doc['metadata'])
        self.assertEqual(docs[1]['metadata']['namespace'], 'regproc')

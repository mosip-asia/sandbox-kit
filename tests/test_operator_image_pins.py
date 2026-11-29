"""Operator CR image fields and CLI arguments must not bypass digest locks."""
import copy
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]
from pin_manifest_images import pin_operator_images, operator_image_fields, operator_reference, canonical_digest
from verify_effective_manifests import inspect


class OperatorImagePins(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lock = json.loads((KIT / 'upstream-lock.json').read_bytes())

    def test_monitoring_image_and_reloader_are_both_pinned(self):
        docs = [{'apiVersion': 'monitoring.coreos.com/v1', 'kind': 'Prometheus',
                 'metadata': {'name': 'prometheus'}, 'spec': {'image': 'docker.io/rancher/mirrored-prometheus-prometheus:v2.45.0'}},
                {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': 'operator'},
                 'spec': {'template': {'spec': {'containers': [{'args': ['--prometheus-config-reloader=docker.io/rancher/mirrored-prometheus-operator-prometheus-config-reloader:v0.65.1']}]}}}}]
        self.assertTrue(inspect(docs[:1], self.lock))
        self.assertEqual(pin_operator_images(docs, self.lock), 2)
        self.assertIn('@sha256:', docs[0]['spec']['image'])
        self.assertIn('@sha256:', docs[1]['spec']['template']['spec']['containers'][0]['args'][0])
        self.assertFalse(inspect(docs[:1], self.lock))

    def test_logging_tuple_builds_an_immutable_tagged_digest_and_is_idempotent(self):
        docs = [{'apiVersion': 'logging.banzaicloud.io/v1beta1', 'kind': 'Logging',
                 'metadata': {'name': 'logging'}, 'spec': {'fluentd': {
                     'image': {'repository': 'rancher/mirrored-banzaicloud-fluentd', 'tag': 'v1.14.6-alpine-5'},
                     'configReloaderImage': {'repository': 'rancher/mirrored-jimmidyson-configmap-reload', 'tag': 'v0.4.0'}}}}]
        self.assertEqual(pin_operator_images(docs, self.lock), 2)
        pinned = copy.deepcopy(docs)
        pin_operator_images(docs, self.lock)
        self.assertEqual(docs, pinned)
        self.assertFalse(inspect(docs, self.lock))
        refs = [canonical_digest(operator_reference(owner, key, form)) for owner, key, form in operator_image_fields(docs)]
        self.assertTrue(all('/' in ref and '@sha256:' in ref for ref in refs))

    def test_default_or_unknown_images_are_denied(self):
        for spec in [{}, {'image': 'unreviewed/prometheus:latest'}, {'image': 'docker.io/rancher/mirrored-prometheus-prometheus:v2.45.0', 'thanos': {'version': 'v0.30.2'}}]:
            docs = [{'apiVersion': 'monitoring.coreos.com/v1', 'kind': 'Prometheus', 'metadata': {'name': 'prometheus'}, 'spec': spec}]
            with self.assertRaises(ValueError):
                pin_operator_images(docs, self.lock)
            self.assertTrue(inspect(docs, self.lock))


    def test_container_tagged_digest_is_the_same_locked_binary(self):
        from pin_manifest_images import pin_images
        row=next(r for r in self.lock['reference_image_manifests'] if r['image']=='rancher/shell:v0.1.25')
        prefix=row['registry']+'/'+row['repository']
        docs=[{'kind':'Pod','spec':{'containers':[{'image':prefix+':v0.1.25@'+row['linux_amd64_digest']}]}}]
        self.assertEqual(pin_images(docs,self.lock),1)
        self.assertEqual(docs[0]['spec']['containers'][0]['image'],prefix+'@'+row['linux_amd64_digest'])
        docs[0]['spec']['containers'][0]['image']=prefix+':v0.1.25@sha256:'+'0'*64
        with self.assertRaises(ValueError):pin_images(docs,self.lock)

if __name__ == '__main__':
    unittest.main()

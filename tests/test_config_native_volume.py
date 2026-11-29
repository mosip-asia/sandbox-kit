"""Resident native overlay must not introduce an empty/unowned static NFS PV."""
import copy
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from pin_manifest_images import remove_unused_config_volume


class ConfigNativeVolume(unittest.TestCase):
    def fixture(self):
        docs = [{'kind': 'PersistentVolume', 'metadata': {'name': 'config-server'},
                 'spec': {'nfs': {'server': '', 'path': ''}}},
                {'kind': 'PersistentVolumeClaim', 'metadata': {'name': 'config-server', 'namespace': 'config-server'}}]
        pod = {'volumes': [{'name': 'config-server', 'persistentVolumeClaim': {'claimName': 'config-server'}}]}
        container = {'volumeMounts': [{'name': 'config-server', 'mountPath': '/var/lib/config_repo'}]}
        return docs, pod, container

    def test_only_unused_empty_static_pair_is_removed(self):
        docs, pod, container = self.fixture()
        removed = remove_unused_config_volume(docs, pod, container)
        self.assertEqual(len(removed), 2)
        self.assertEqual(pod['volumes'], [])
        self.assertEqual(container['volumeMounts'], [])
        self.assertEqual(remove_unused_config_volume([], pod, container), [])
        docs, pod, container = self.fixture()
        docs[0]['spec']['nfs'] = {'server': None, 'path': None}
        self.assertEqual(len(remove_unused_config_volume(docs, pod, container)), 2)

    def test_configured_or_missing_storage_is_never_silently_discarded(self):
        for variant in ['configured', 'missing']:
            docs, pod, container = self.fixture()
            if variant == 'configured': docs[0]['spec']['nfs']['server'] = '10.20.1.3'
            else: docs.pop()
            before = copy.deepcopy((docs, pod, container))
            with self.assertRaises(ValueError): remove_unused_config_volume(docs, pod, container)
            self.assertEqual((docs, pod, container), before)


if __name__ == '__main__': unittest.main()

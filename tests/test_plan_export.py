"""Tests for exporting a retained machines-layer plan for inspection."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import plan_export

PREFIX = 'environments/e1/chains/chain-1/capacity/plan/1/'


class Client:
    def __init__(self, objects):
        self.objects = objects

    def get_object(self, **kw):
        return {'Body': io.BytesIO(self.objects[kw['Key']])}


class Store:
    bucket, account_id = 'b', '123456789012'

    def __init__(self, document=b'{"resource_changes": []}', tamper=False):
        manifest = {'files': {'prepared-plan.json': {'sha256': hashlib.sha256(document).hexdigest(), 'bytes': len(document)}}}
        self.client = Client({PREFIX + 'plan-evidence.json': json.dumps(manifest).encode(),
                              PREFIX + 'prepared-plan.json': b'tampered' if tamper else document})


class ExportTests(unittest.TestCase):
    def run_export(self, store, stage='capacity'):
        with tempfile.TemporaryDirectory() as directory:
            result = plan_export.export('e1', 'chain-1', stage, 1, directory, store=store)
            return result, (Path(directory) / result['file']).read_bytes()

    def test_exports_the_verified_plan_json(self):
        result, data = self.run_export(Store())
        self.assertEqual(data, b'{"resource_changes": []}')
        self.assertEqual(result['file'], 'chain-1-capacity-attempt-1-plan.json')

    def test_a_tampered_plan_or_secret_looking_content_is_refused(self):
        with self.assertRaises(ValueError):
            self.run_export(Store(tamper=True))
        with self.assertRaises(ValueError):
            self.run_export(Store(document=b'{"x": "-----BEGIN PRIVATE KEY-----"}'))

    def test_only_known_plan_stages_can_be_exported(self):
        for stage in ('hosts', 'verify', 'environment'):
            with self.subTest(stage=stage), self.assertRaises(ValueError):
                self.run_export(Store(), stage=stage)

    def test_a_cluster_plan_is_exported_only_as_a_redacted_outline(self):
        plan = {'format_version': '1.2', 'terraform_version': '1.16.0', 'variables': {'x': {'value': 'SECRETVAR9999'}},
                'planned_values': {'leak': 'PLANNEDSECRET1'},
                'resource_changes': [{'address': 'helm_release.app["a"]', 'mode': 'managed', 'type': 'helm_release', 'name': 'a',
                                      'provider_name': 'helm', 'change': {'actions': ['create'], 'before': None,
                                      'after': {'name': 'app', 'namespace': 'ns', 'chart': 'c', 'version': '1.0',
                                                'values': ['password: hunter2hunter2'], 'admin_password': 'hunter2hunter2',
                                                'timeout': 600, 'token': 'tok-abcdefgh', 'note': 'plain',
                                                'other': 'sens-value-1234'},
                                      'after_sensitive': {'other': True}}}]}
        document = json.dumps(plan).encode()
        store = Store(document=document)
        store.client.objects[PREFIX.replace('capacity', 'platform') + 'plan-evidence.json'] = store.client.objects[PREFIX + 'plan-evidence.json']
        store.client.objects[PREFIX.replace('capacity', 'platform') + 'prepared-plan.json'] = document
        result, data = self.run_export(store, stage='platform')
        text = data.decode()
        for leaked in ('hunter2', 'tok-abcdefgh', 'SECRETVAR9999', 'PLANNEDSECRET1', 'sens-value-1234'):
            self.assertNotIn(leaked, text)
        outline = json.loads(text)
        row = outline['resource_changes'][0]
        self.assertEqual((row['address'], row['change']['actions']), ('helm_release.app["a"]', ['create']))
        self.assertEqual((row['change']['after']['chart'], row['change']['after']['timeout'], row['change']['after']['note']), ('c', 600, 'plain'))
        self.assertTrue(outline['outline_only'])
        self.assertTrue(result['file'].endswith('platform-attempt-1-plan-outline.json'))


if __name__ == '__main__':
    unittest.main()

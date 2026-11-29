"""Tests for the retained Rancher SAML signing pair."""
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))

import runner_saml


class Store:
    def __init__(self):
        self.objects = {}

    def create_or_read(self, name, value):
        winner = self.objects.setdefault(name, value)
        return winner, 'v1'


class SamlTests(unittest.TestCase):
    def test_pair_is_generated_once_and_reused_across_retries(self):
        store = Store()
        first, version = runner_saml.generate_and_retain(store)
        again, _ = runner_saml.generate_and_retain(store)
        self.assertEqual(first, again)
        self.assertEqual(version, 'v1')
        self.assertIn('BEGIN CERTIFICATE', first['certificate'])

    def test_mismatched_stored_pair_is_refused(self):
        a, b = runner_saml.generate(), runner_saml.generate()
        store = Store()
        store.objects[runner_saml.NAME] = (json.dumps({'certificate': a['certificate'], 'private_key': b['private_key']}) + '\n').encode()
        with self.assertRaises(ValueError):
            runner_saml.generate_and_retain(store)

    def test_malformed_stored_values_are_refused(self):
        for raw in (b'not json', b'{"certificate": "x"}'):
            store = Store()
            store.objects[runner_saml.NAME] = raw
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                runner_saml.generate_and_retain(store)


if __name__ == '__main__':
    unittest.main()

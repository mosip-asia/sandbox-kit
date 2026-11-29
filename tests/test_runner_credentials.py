"""Generated password subset and cross-file aliases, without cloud access."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import runner_credentials as rc


class RunnerCredentialsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        cls.cache = KIT / 'private/upstream-artifacts'
        if not cls.cache.is_dir():
            raise unittest.SkipTest('hash-locked chart cache required')

    def test_generated_subset_uses_source_formats_and_required_aliases(self):
        bundle = rc.generate(self.lock, self.cache)
        external = bundle['external_generated']
        obs = bundle['observation']
        for field in ('minio_root_user', 'minio_root_password'):
            self.assertEqual(external['bootstrap'][field], bundle['mosip'][field])
        self.assertEqual(bundle['main_generated'], {'keycloak_admin_password': obs['keycloak_admin_password']})
        self.assertEqual(bundle['rancher_runtime']['bootstrap_password'], obs['rancher_bootstrap_password'])
        self.assertNotEqual(bundle['rancher_runtime']['admin_password'], obs['rancher_bootstrap_password'])
        self.assertEqual(len(obs), 5)
        self.assertEqual(len(set(obs.values())), 5)
        self.assertEqual(len(bundle['mosip']['conf_secrets']), 20)
        rc.validate_conf_secrets(bundle['mosip']['conf_secrets'], self.lock, self.cache)
        self.assertEqual(set(external['keycloak_client_secrets']), set(rc._client_names(self.lock, self.cache)))
        self.assertNotIn('captcha', external['bootstrap'])
        self.assertNotIn('s3_pretext_value', external['bootstrap'])
        self.assertEqual(set(bundle['main_generated']), {'keycloak_admin_password'})
        self.assertNotIn('postgres_root_password', external)

    def test_fresh_bundle_and_colliding_observation_values_rejected(self):
        first, second = rc.generate(self.lock, self.cache), rc.generate(self.lock, self.cache)
        self.assertNotEqual(first['external_generated']['dbuser_password'], second['external_generated']['dbuser_password'])
        with patch.object(rc, 'token', return_value='a' * 64), self.assertRaises(ValueError):
            rc.generate(self.lock, self.cache)

    def test_chart_or_source_validator_failure_stops_generation(self):
        with patch.object(rc, '_client_names', side_effect=ValueError('invalid source')), self.assertRaises(ValueError):
            rc.generate(self.lock, self.cache)
        with patch.object(rc, 'validate_conf_secrets', side_effect=ValueError('invalid source')), self.assertRaises(ValueError):
            rc.generate(self.lock, self.cache)

    def test_generation_retains_and_reuses_the_stored_bundle(self):
        class Store:
            def __init__(self): self.value = None; self.calls = 0
            def create_or_read(self, name, proposed):
                self.calls += 1
                self.assert_name = name
                if self.value is None: self.value = proposed
                return self.value, 'version-1'

        store = Store()
        with patch.object(rc, 'generate', side_effect=[rc.generate(self.lock, self.cache), rc.generate(self.lock, self.cache)]):
            first, version = rc.generate_and_retain(store, self.lock, self.cache)
            second, second_version = rc.generate_and_retain(store, self.lock, self.cache)
        self.assertEqual(store.assert_name, 'runner-inputs')
        self.assertEqual(store.calls, 2)
        self.assertEqual((version, second_version), ('version-1', 'version-1'))
        self.assertEqual(first, second)

    def test_generation_rejects_invalid_stored_winner(self):
        class Store:
            def create_or_read(self, name, proposed): return b'{"unexpected":true}', 'version-1'
        with self.assertRaisesRegex(ValueError, 'fields differ'):
            rc.generate_and_retain(Store(), self.lock, self.cache)

    def test_external_assembly_matches_compiler_schema(self):
        bundle = rc.generate(self.lock, self.cache)
        document, bootstrap = rc.assemble_external(bundle, 'p' * 40, 'site-key', 'secret-key')
        self.assertEqual(set(document), set(bundle['external_generated']) | {'postgres_root_password'})
        self.assertEqual(document['postgres_root_password'], 'p' * 40)
        self.assertEqual(bootstrap['s3_pretext_value'], '')
        self.assertTrue(all(value == 'site-key' if key.endswith('site-key') else value == 'secret-key'
                            for key, value in bootstrap['captcha'].items()))
        self.assertEqual(document['bootstrap'], bootstrap)
        with self.assertRaisesRegex(ValueError, 'Both external CAPTCHA'):
            rc.assemble_external(bundle, 'p' * 40, None, 'secret-key')


if __name__ == '__main__':
    unittest.main()

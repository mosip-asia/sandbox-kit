"""Generated selection credentials match the fixture shape, are random, and never leak into output."""
from pathlib import Path
import json
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
from kit_environments import reference
import selection_credentials as sc

NAMES = ['mosip_abis_client_secret', 'mosip_admin_client_secret']
KEYS = ['prereg-captcha-site-key', 'prereg-captcha-secret-key']


class SelectionCredentials(unittest.TestCase):
    def test_shape_matches_the_fixture_and_secrets_are_long_and_distinct(self):
        generated = sc.generate('hackathon-small', NAMES, KEYS)
        fixture = {n: 'x' for n in sc.PASSWORDS}
        fixture['bootstrap'] = {'minio_root_user': 'x', 'minio_root_password': 'x', 's3_pretext_value': '',
                                'captcha': dict.fromkeys(KEYS, 'x')}
        fixture['keycloak_client_secrets'] = dict.fromkeys(NAMES, 'x')
        self.assertTrue(sc.shape_matches(generated, fixture))
        secrets_ = [generated[n] for n in sc.PASSWORDS] + list(generated['keycloak_client_secrets'].values()) + [generated['bootstrap']['minio_root_password']]
        self.assertTrue(all(len(s) == 64 and s.isalnum() for s in secrets_))
        self.assertEqual(len(set(secrets_)), len(secrets_))
        self.assertNotIn('fixture', json.dumps(generated))
        self.assertTrue(10 <= len(generated['bootstrap']['minio_root_user']) <= 12)
        self.assertNotEqual(generated, sc.generate('hackathon-small', NAMES, KEYS))

    def test_refuses_reference_and_bad_names(self):
        with self.assertRaisesRegex(ValueError, 'reference environment'):
            sc.generate(reference()['id'], NAMES, KEYS)
        for names in ([], ['a', 'a']):
            with self.assertRaises(ValueError):
                sc.generate('hackathon-small', names, KEYS)

    def test_file_is_owner_only_not_overwritten_and_digest_only_is_returned(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'private' / 'external-credentials.json'
            digest = sc.write('hackathon-small', path, NAMES, KEYS)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(digest, sc.digest(path.read_bytes()))
            self.assertNotIn(digest, path.read_text())
            with self.assertRaises(FileExistsError):
                sc.write('hackathon-small', path, NAMES, KEYS)

    def test_checked_in_cli_names_match_the_fixture_schema(self):
        from profile_render import offline_external_credentials
        lock = json.loads((Path(sc.KIT) / 'upstream-lock.json').read_bytes())
        cache = Path(sc.KIT) / 'private/upstream-artifacts'
        if not cache.is_dir():
            self.skipTest('locked chart cache required')
        fixture = offline_external_credentials(lock, cache)
        from build_external_bootstrap import CAPTCHA_KEYS
        names = list(fixture['keycloak_client_secrets'])
        self.assertTrue(sc.shape_matches(sc.generate('hackathon-small', names, CAPTCHA_KEYS), fixture))


if __name__ == '__main__':
    unittest.main()

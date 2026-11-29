"""The merged external credentials are validated like the compilers do and never overwrite or print values."""
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import reference_credentials as rc
from build_external_bootstrap import CAPTCHA_KEYS

LONG = lambda label: label[:1] * 40


def external():
    return {'bootstrap': {'minio_root_user': 'root', 'minio_root_password': LONG('m'), 's3_pretext_value': 'pre',
                          'captcha': {key: 'old-' + key for key in CAPTCHA_KEYS}},
            'dbuser_password': LONG('d'), 'keycloak_admin_password': LONG('a'), 'keycloak_management_password': LONG('g'),
            'keycloak_database_password': LONG('b'), 'keycloak_postgres_admin_password': LONG('p'),
            'keycloak_client_secrets': {'mosip_ida_client_secret': LONG('i')}}


class Merged(unittest.TestCase):
    def test_adds_the_postgres_password_and_keeps_the_rest(self):
        document, bootstrap = rc.merged(external(), LONG('r'))
        self.assertEqual(document['postgres_root_password'], LONG('r'))
        self.assertEqual(bootstrap, external()['bootstrap'])
        self.assertEqual({k: v for k, v in document.items() if k != 'postgres_root_password'}, external())

    def test_the_one_captcha_pair_fills_all_six_fields(self):
        document, bootstrap = rc.merged(external(), LONG('r'), 'SITE', 'SECRET')
        self.assertEqual(set(bootstrap['captcha']), set(CAPTCHA_KEYS))
        for key, value in bootstrap['captcha'].items():
            self.assertEqual(value, 'SITE' if key.endswith('site-key') else 'SECRET')
        self.assertEqual(document['bootstrap'], bootstrap)

    def test_refusals(self):
        bad = external(); bad['extra'] = 'x'
        for label, args in (('unexpected field', (bad, LONG('r'))), ('short postgres password', (external(), 'short')),
                            ('only one captcha key', (external(), LONG('r'), 'SITE', None))):
            with self.subTest(label), self.assertRaises(ValueError):
                rc.merged(*args)
        missing = external(); missing['bootstrap']['captcha'].pop(CAPTCHA_KEYS[0])
        with self.assertRaisesRegex(ValueError, 'six CAPTCHA'):
            rc.merged(missing, LONG('r'))
        empty = external(); empty['bootstrap']['captcha'][CAPTCHA_KEYS[1]] = ''
        with self.assertRaisesRegex(ValueError, 'six CAPTCHA'):
            rc.merged(empty, LONG('r'))
        weak = external(); weak['dbuser_password'] = 'short'
        with self.assertRaisesRegex(ValueError, 'dbuser_password'):
            rc.merged(weak, LONG('r'))

    def test_input_is_not_mutated(self):
        original = external()
        before = copy.deepcopy(original)
        rc.merged(original, LONG('r'), 'S', 'K')
        self.assertEqual(original, before)


class Command(unittest.TestCase):
    def test_writes_private_files_prints_no_values_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'external.json').write_text(json.dumps(external()))
            (root / 'pg').write_text(LONG('r') + '\n')
            argv = ['x', '--external', str(root / 'external.json'), '--postgres-password-file', str(root / 'pg'),
                    '--captcha-from-environment', '--output', str(root / 'full.json'), '--bootstrap-output', str(root / 'boot.json')]
            with patch.dict(os.environ, {'ESIGNET_CAPTCHA_SITE_KEY': 'SITE-VALUE', 'ESIGNET_CAPTCHA_SECRET_KEY': 'SECRET-VALUE'}), \
                    patch('sys.argv', argv), patch('builtins.print') as printed:
                rc.main()
                shown = json.dumps(printed.call_args_list)
                for value in ('SITE-VALUE', 'SECRET-VALUE', LONG('r'), LONG('m')):
                    self.assertNotIn(value, shown)
                with self.assertRaises(FileExistsError):
                    rc.main()
            self.assertEqual(oct((root / 'full.json').stat().st_mode & 0o777), '0o600')
            self.assertEqual(json.loads((root / 'boot.json').read_text())['captcha'][CAPTCHA_KEYS[0]], 'SITE-VALUE')


if __name__ == '__main__':
    unittest.main()

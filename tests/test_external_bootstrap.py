"""Faithful external hook inputs and retained credential boundaries."""
import base64
import json
import subprocess
import tempfile
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from build_external_bootstrap import resources, CAPTCHA_KEYS


class ExternalBootstrap(unittest.TestCase):
    def credentials(self):
        return {'minio_root_user': 'fixture-user', 'minio_root_password': 'fixture-' * 8,
                's3_pretext_value': '', 'captcha': {key: 'fixture-only' for key in CAPTCHA_KEYS}}

    def test_upstream_settings_and_retained_minio_identity(self):
        objects = resources(self.credentials(), {'installation-domain': 'sandboxkit.sandbox.fixture.invalid', 'installation-name': 'sandboxkit'})
        self.assertEqual(len(objects), 6)
        self.assertEqual(base64.b64decode(objects[1]['data']['s3-user-secret']).decode(), self.credentials()['minio_root_password'])
        self.assertEqual(objects[4]['data']['smtp-host'], 'mock-smtp.mock-smtp')
        self.assertEqual(objects[4]['data']['smtp-port'], '8025')
        self.assertEqual(set(objects[2]['data']), set(CAPTCHA_KEYS))
        self.assertTrue(all(o['metadata']['labels']['sandbox-kit-environment'] == REFERENCE + '-sandbox-kit' for o in objects))

    def test_normal_reapply_is_deterministic(self):
        global_data = {'installation-domain': 'sandboxkit.sandbox.fixture.invalid'}
        self.assertEqual(resources(self.credentials(), global_data), resources(self.credentials(), global_data))

    def test_missing_captcha_or_wrong_environment_denied(self):
        credentials = self.credentials(); credentials['captcha'].pop(CAPTCHA_KEYS[0])
        with self.assertRaises(ValueError):
            resources(credentials, {'installation-domain': 'sandboxkit.sandbox.fixture.invalid'})
        with self.assertRaises(ValueError):
            resources(self.credentials(), {'installation-domain': 'another-environment'})


    def test_cli_protects_secret_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); credential = root/'credentials.json'; credential.write_text(json.dumps(self.credentials())); credential.chmod(0o600)
            global_input = root/'global.json'; global_input.write_text(json.dumps({'installation-domain':'sandboxkit.sandbox.fixture.invalid'}))
            output = root/'bootstrap.json'
            result = subprocess.run([sys.executable, str(KIT/'scripts/implementation/build_external_bootstrap.py'), '--credentials', str(credential), '--global-input', str(global_input), '--captcha', 'on', '--output', str(output)], capture_output=True, text=True, check=True)
            self.assertEqual(output.stat().st_mode & 0o077, 0)
            self.assertEqual(json.loads(result.stdout)['resources'], 6)
            self.assertNotIn(self.credentials()['minio_root_password'], result.stdout)

    def test_the_cli_needs_the_captcha_state_stated_and_checks_the_credentials_against_it(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); credential = root/'credentials.json'; credential.chmod(0o600) if credential.exists() else None
            global_input = root/'global.json'; global_input.write_text(json.dumps({'installation-domain':'sandboxkit.sandbox.fixture.invalid'}))
            def run(credentials, *state):
                credential.write_text(json.dumps(credentials)); credential.chmod(0o600)
                output = root/('out-%d.json' % len(list(root.glob('out-*.json'))))
                return subprocess.run([sys.executable, str(KIT/'scripts/implementation/build_external_bootstrap.py'), '--credentials', str(credential),
                                       '--global-input', str(global_input), *state, '--output', str(output)], capture_output=True, text=True)
            empty = self.credentials(); empty['captcha'] = {key: '' for key in CAPTCHA_KEYS}
            self.assertNotEqual(run(self.credentials()).returncode, 0)                          # no state stated: refused
            self.assertEqual(run(empty, '--captcha', 'off').returncode, 0)
            self.assertNotEqual(run(self.credentials(), '--captcha', 'off').returncode, 0)      # a real or placeholder value while off
            self.assertNotEqual(run(empty, '--captcha', 'on').returncode, 0)                    # an empty value while on


if __name__ == '__main__':
    unittest.main()

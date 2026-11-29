"""Validate real certificate bytes and reject inconsistent protected credentials."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from validate_reference_production_inputs import audit, certificate_pair, REQUIRED, openssl_binary


class ProductionInputs(unittest.TestCase):
    def test_missing_inputs_fail_closed_without_values(self):
        with tempfile.TemporaryDirectory() as directory:
            result = audit(Path(directory))
        self.assertFalse(result['passed'])
        self.assertTrue(all(r['status'] == 'blocked' for r in result['checks']))
        self.assertFalse(result['apply_authorized'])

    def test_duplicate_json_keys_and_errors_do_not_leak_values(self):
        secret = 'protected-value-never-print'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ['observation_credentials', 'main_credentials', 'prerequisite_credentials', 'external_credentials', 'mosip_credentials']:
                path = root / REQUIRED[name]
                path.parent.mkdir(mode=0o700, exist_ok=True)
                path.write_text('{"duplicate":"' + secret + '","duplicate":"second"}')
                path.chmod(0o600)
            result = audit(root)
        self.assertEqual(result['checks'][0]['status'], 'failed')
        self.assertNotIn(secret, json.dumps(result))

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required')
    def test_real_certificate_pair_hostname_and_wrong_key(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def make(name):
                subprocess.run([openssl_binary(), 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                                '-subj', '/CN=*.example.test', '-addext', 'subjectAltName=DNS:*.example.test',
                                '-keyout', str(root / (name + '.key')), '-out', str(root / (name + '.crt'))],
                               check=True, capture_output=True, timeout=30)
            make('first'); make('second')
            result = certificate_pair(root / 'first.crt', root / 'first.key', ['api.example.test'])
            self.assertFalse(result['trust_chain_accepted'])
            with self.assertRaises(ValueError):
                certificate_pair(root / 'first.crt', root / 'second.key')
            with self.assertRaises(ValueError):
                certificate_pair(root / 'first.crt', root / 'first.key', ['other.invalid'])
            with self.assertRaises(ValueError):
                certificate_pair(root / 'first.crt', root / 'first.key', ['deep.api.example.test'])


if __name__ == '__main__': unittest.main()

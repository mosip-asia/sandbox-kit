"""Tests for the DNS-01 issuance command construction and its safety rules."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import tls_issue_runner as runner
import tls_store


class IssueTests(unittest.TestCase):
    def test_command_names_apex_and_wildcard_the_chosen_server_and_private_directories(self):
        command = runner.certbot_command('e1.example.org', 'staging', '/tmp/x', ['--register-unsafely-without-email'])
        self.assertIn('--dns-route53', command)
        self.assertEqual([command[i + 1] for i, v in enumerate(command) if v == '-d'], ['e1.example.org', '*.e1.example.org'])
        self.assertIn('acme-staging-v02', command[command.index('--server') + 1])
        production = runner.certbot_command('e1.example.org', 'production', '/tmp/x', [])
        self.assertNotIn('staging', production[production.index('--server') + 1])
        for flag in ('--config-dir', '--work-dir', '--logs-dir'):
            self.assertTrue(command[command.index(flag) + 1].startswith('/tmp/x/'))

    def test_a_failed_certbot_run_reports_only_a_fixed_token(self):
        failed = type('R', (), {'returncode': 1, 'stdout': b'secret', 'stderr': b'secret'})()
        with patch('tls_issue_runner.subprocess.run', return_value=failed), tempfile_dir() as directory:
            with self.assertRaises(tls_store.TlsRefused) as caught:
                runner.issue('e1.example.org', 'staging', directory)
        self.assertEqual(caught.exception.code, 'IssuanceFailed')
        self.assertNotIn('secret', str(caught.exception))

    def test_only_staging_and_production_endpoints_exist(self):
        self.assertEqual(set(runner.SERVERS), {'staging', 'production'})
        self.assertTrue(all(url.startswith('https://') for url in runner.SERVERS.values()))


def tempfile_dir():
    import tempfile
    return tempfile.TemporaryDirectory()


if __name__ == '__main__':
    unittest.main()

"""The optional status details never read private keys or change lifecycle behavior."""
import datetime as dt
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import deployment_lifecycle as lifecycle
import tls_store


class Store:
    bucket, account_id = 'bucket', '123456789012'
    def __init__(self, responses):
        self.client, self.responses, self.keys = self, responses, []
    def get_object(self, *, Bucket, ExpectedBucketOwner, Key):
        self.keys.append(Key)
        value = self.responses.get(Key)
        if value is None:
            raise RuntimeError('sensitive error that must not be printed')
        return {'Body': io.BytesIO(value)}


class StatusExtras(unittest.TestCase):
    def test_reads_only_certificates_and_handles_each_cluster_independently(self):
        config = {'environments': {'env': {'profile': 'rdi-reference', 'size': 'full'}}, 'dns': {'dns_suffix': 'example.invalid'}}
        store = Store({'environments/env/external/tls/main.crt': b'certificate'})
        with patch.object(tls_store, 'not_after', return_value=dt.datetime(2027, 2, 1, tzinfo=dt.timezone.utc)):
            self.assertEqual(lifecycle.stored_certificate_expiries('env', config, store), {'main': '2027-02-01T00:00:00Z', 'observ': None})
        self.assertEqual(store.keys, ['environments/env/external/tls/main.crt', 'environments/env/external/tls/observ.crt'])

    def test_corrupt_and_oversized_certificates_report_unavailable(self):
        config = {'environments': {'env': {'profile': 'hackathon', 'size': 'small'}}, 'dns': {'dns_suffix': 'example.invalid'}}
        for body in (b'', b'x' * (1024 * 1024 + 1), b'bad'):
            store = Store({'environments/env/external/tls/main.crt': body})
            with patch.object(tls_store, 'not_after', side_effect=ValueError('secret')):
                self.assertEqual(lifecycle.stored_certificate_expiries('env', config, store), {'main': None})

    def test_summary_labels_recorded_and_optional_information(self):
        result = {'environment': 'env', 'deployment': 'held', 'chain_id': 'chain-1', 'power': 'running', 'guard_present': False,
                  'state_locks': [], 'deployed_revision': 'commit', 'deployment_generation': 'gen', 'stages': {}, 'chain_state_present': True,
                  'deployment_complete': True, 'deployment_verified': True, 'verification': 'current: workloads and browser journey passed',
                  'checks': {'workloads': {'state': 'passed'}, 'browser-journey': {'state': 'passed'}}, 'deploy_run_live': False,
                  'teardown_verified': False, 'other_runs': [], 'deploy_authorization_expires_at': '2027-01-01', 'next': ['verify'],
                  'stored_certificates': {'main': '2027-02-01T00:00:00Z', 'observ': None}}
        summary = lifecycle.status_summary(result)
        for phrase in ('recorded checks, not live health', 'headless browser journey', 'not checked on live endpoints',
                       'main: 2027-02-01T00:00:00Z', 'observ: unavailable', 'personal VPN access', 'application update'):
            self.assertIn(phrase, summary)


if __name__ == '__main__':
    unittest.main()

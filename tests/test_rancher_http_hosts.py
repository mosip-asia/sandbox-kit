"""The locked HTTP client allows only reviewed origins, now including a declared selection environment's IAM host."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
SELECTION_DOMAIN = ke.environment('hackathon-small')['domain']
import rancher_http as rh


class Requests:
    class Session:
        trust_env = True


class LockedHosts(unittest.TestCase):
    def test_selection_iam_host_is_allowed_and_arbitrary_hosts_are_not(self):
        self.assertIn('iam.hackathon-small.sandbox.fixture.invalid', rh.selection_iam_hosts())
        self.assertNotIn('iam.sandboxkit.sandbox.fixture.invalid', rh.selection_iam_hosts())
        client = rh.LockedHTTP(Requests, {'iam.hackathon-small.sandbox.fixture.invalid'})
        self.assertEqual(client.allowed_hosts, frozenset({'iam.hackathon-small.sandbox.fixture.invalid'}))
        rh.LockedHTTP(Requests, {'iam.sandboxkit.sandbox.fixture.invalid'})
        for host in ('iam.evil.example.com', 'iam.hackathon-small.sandbox.fixture.invalid.evil.com', 'esignet.hackathon-small.sandbox.fixture.invalid'):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, 'reviewed reference hosts'):
                rh.LockedHTTP(Requests, {host})
        with self.assertRaises(ValueError):
            rh.LockedHTTP(Requests, set())


if __name__ == '__main__':
    unittest.main()

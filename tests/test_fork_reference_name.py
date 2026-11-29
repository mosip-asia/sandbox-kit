"""A fork may name its reference environment anything: the host bootstrap's scope follows the configured name, as the review that writes it does.

REAL: the transport's preflight and the sources of the three places that write or check the scope. SIMULATED: the registered identity of a renamed environment."""
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import reference_transport

IDENTITY = {'id': 'myrdi', 'domain': 'myrdi.example.org'}


class HostScope(unittest.TestCase):
    def preflight(self, scope):
        review = {'scope': scope, 'source_hashes': reference_transport.source_hashes(), 'lock_sha256': reference_transport.sha(KIT / 'upstream-lock.json'), 'phase': 'none'}
        with patch.object(reference_transport, 'reference_identity', return_value=IDENTITY):
            reference_transport.preflight(review, {}, {})

    def test_the_renamed_environments_own_scope_is_accepted(self):
        with self.assertRaisesRegex(ValueError, 'Only deployment'):        # past the scope check, stopped by the next one
            self.preflight('myrdi-reference-host-bootstrap')

    def test_another_environments_scope_is_refused(self):
        for scope in ('sandboxkit-reference-host-bootstrap', 'myrdi-host-bootstrap'):
            with self.subTest(scope), self.assertRaisesRegex(ValueError, 'Reference source/lock differs'):
                self.preflight(scope)

    def test_no_script_writes_a_fixed_environment_name_into_the_scope(self):
        found = [path.name for path in (KIT / 'scripts').rglob('*.py') if re.search(r"['\"]sandboxkit-reference-host-bootstrap", path.read_text())]
        self.assertEqual(found, [])


if __name__ == '__main__':
    unittest.main()

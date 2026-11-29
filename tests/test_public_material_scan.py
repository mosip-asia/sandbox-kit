"""Tests for the public-material secret scan."""
import base64
from pathlib import Path
import sys
import unittest
from urllib.parse import quote

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))

import public_material_scan as pms

SECRET = 'S3cr3t/Value+with=chars&more'
BUNDLE = {'external': {'db_password': SECRET, 'short': 'abc'}, 'list': ['plain-secret-1234']}


class ScanTests(unittest.TestCase):
    def test_clean_sources_have_no_findings(self):
        self.assertEqual(pms.scan(BUNDLE, {'log': 'nothing sensitive', 'summary': 'ok'}), [])

    def test_raw_and_encoded_forms_are_found_by_source_label_and_encoding(self):
        sources = {'log': 'x ' + SECRET, 'summary': base64.b64encode(SECRET.encode()).decode(),
                   'plan': quote(SECRET, safe=''), 'review': 'list plain-secret-1234'}
        found = pms.scan(BUNDLE, sources)
        self.assertIn(('log', 'external.db_password', 'raw'), found)
        self.assertIn(('summary', 'external.db_password', 'base64'), found)
        self.assertIn(('plan', 'external.db_password', 'url'), found)
        self.assertIn(('review', 'list[0]', 'raw'), found)

    def test_findings_never_contain_the_value(self):
        found = pms.scan(BUNDLE, {'log': SECRET})
        self.assertNotIn(SECRET, repr(found))
        self.assertTrue(all(pms.safe_label(label) for _, label, _ in found))

    def test_unpadded_and_hex_forms(self):
        raw = SECRET.encode()
        import binascii
        sources = {'a': base64.b64encode(raw).decode().rstrip('='), 'b': binascii.hexlify(raw).decode()}
        encodings = {(name, enc) for name, _, enc in pms.scan({'k': SECRET}, sources)}
        self.assertIn(('a', 'base64_unpadded'), encodings)
        self.assertIn(('b', 'hex'), encodings)

    def test_short_values_are_reported_as_unscanned_not_silently_passed(self):
        self.assertEqual(pms.too_short(BUNDLE), ['external.short'])
        self.assertEqual(pms.scan({'short': 'abc'}, {'log': 'abc'}), [])


if __name__ == '__main__':
    unittest.main()

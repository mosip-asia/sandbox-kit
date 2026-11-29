"""The read-only copy of a recovered review differs from the approved one only by its recovery flags."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))

import review_without_recovery as rwr


class DeriveTests(unittest.TestCase):
    def test_only_the_recovery_flags_are_removed_and_the_original_is_untouched(self):
        approved = {'environment': 'e', 'stages': {'mosip': {'approved': True, 'authorization_id': 'chain-1',
                    'capacity_apply_allowed': False, 'mosip_completion_recovery': True,
                    'bootstrap': {'previous_initialization_record': {'path': 'p', 'sha256': 'f' * 64}},
                    'bound_files': [{'path': 'a', 'sha256': '1' * 64}]}}}
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'approved.json'
            source.write_text(json.dumps(approved))
            before = source.read_bytes()
            result = rwr.derive(source, Path(directory) / 'readonly.json')
            copy = json.loads((Path(directory) / 'readonly.json').read_bytes())
            self.assertEqual(result['removed'], ['mosip.mosip_completion_recovery'])
            expected = json.loads(before)
            del expected['stages']['mosip']['mosip_completion_recovery']
            self.assertEqual(copy, expected)
            self.assertEqual(source.read_bytes(), before)
            self.assertEqual((Path(directory) / 'readonly.json').stat().st_mode & 0o777, 0o600)

    def test_a_review_without_flags_is_copied_unchanged_and_an_existing_target_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'a.json'
            source.write_text(json.dumps({'stages': {'platform': {'approved': True}}}))
            self.assertEqual(rwr.derive(source, Path(directory) / 'b.json')['removed'], [])
            with self.assertRaises(FileExistsError):
                rwr.derive(source, Path(directory) / 'b.json')


if __name__ == '__main__':
    unittest.main()

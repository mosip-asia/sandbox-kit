"""The MOSIP pass selection that gates verification and every later stage."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
import orchestrator_mosip_final as final

SHA = 'a' * 64


def needs(base, succeeded, passes=4):
    """`base` is the attempt number of the initial pass's review; pass k reviews attempt base + k. `succeeded` is the set of pass suffixes whose apply succeeded."""
    result = {}
    for suffix, number in final.PASSES[:passes + 1]:
        result['mosip_review' + suffix] = {'result': 'success', 'outputs': {'attempt': str(base + number), 'review_sha256': SHA, 'bundle_sha256': 'b' * 64}}
        result['mosip_apply' + suffix] = {'result': 'success' if suffix in succeeded else 'failure'}
    return result


class PassSelection(unittest.TestCase):
    """Found offline (24 Nov): the rule assumed the initial pass is attempt 1, so a held chain with earlier MOSIP attempts refused here and verification never ran."""
    def test_a_fresh_chain_keeps_its_attempt_numbers(self):
        self.assertEqual(final.pick(needs(1, {''}))['attempt'], '1')
        self.assertEqual(final.pick(needs(1, {'_r2'}))['attempt'], '3')
        self.assertEqual(final.pick(needs(1, {'_r2'}))['recovery_passes'], '2')

    def test_a_held_chain_with_earlier_attempts_selects_by_its_own_base(self):
        self.assertEqual(final.pick(needs(12, {''})), {'attempt': '12', 'review_sha256': SHA, 'bundle_sha256': 'b' * 64, 'recovery_passes': '0'})
        self.assertEqual(final.pick(needs(12, {'_r2'}))['attempt'], '14')
        self.assertEqual(final.pick(needs(12, {'_r4'}))['attempt'], '16')

    def test_the_last_succeeded_pass_wins(self):
        self.assertEqual(final.pick(needs(12, {'', '_r1'}))['attempt'], '13')

    def test_a_pass_that_does_not_carry_its_own_number_is_refused(self):
        wrong = needs(12, {'_r1'})
        wrong['mosip_review_r1']['outputs']['attempt'] = '12'               # the initial pass's number
        with self.assertRaises(ValueError):
            final.pick(wrong)
        skipped = needs(12, {'_r2'})
        skipped['mosip_review_r2']['outputs']['attempt'] = '15'             # a gap: the attempts in between were not this run's
        with self.assertRaises(ValueError):
            final.pick(skipped)

    def test_missing_or_malformed_numbers_and_digests_are_refused(self):
        for mutate in (lambda n: n['mosip_review']['outputs'].pop('attempt'), lambda n: n['mosip_review']['outputs'].update(attempt='0'),
                       lambda n: n['mosip_review']['outputs'].update(attempt='x'), lambda n: n.pop('mosip_review'),
                       lambda n: n['mosip_review']['outputs'].update(review_sha256='short'), lambda n: n['mosip_review']['outputs'].update(bundle_sha256='')):
            value = needs(12, {''})
            mutate(value)
            with self.subTest(), self.assertRaises(ValueError):
                final.pick(value)
        with self.assertRaises(ValueError):
            final.pick(needs(12, set()))

    def test_the_command_line_writes_the_selected_pass(self):
        import os, tempfile
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'out'
            os.environ['NEEDS_JSON'] = json.dumps(needs(12, {'_r1'}))
            try:
                final.main(['--output', str(out)])
            finally:
                del os.environ['NEEDS_JSON']
            self.assertIn('attempt=13\n', out.read_text())
            self.assertIn('recovery_passes=1\n', out.read_text())

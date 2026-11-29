import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from chain_recovery_policy import recovery_decision


def snapshot(jobs=(), workloads=()):
    return {'completed_initializer_jobs': list(jobs), 'ready_workloads': list(workloads)}


class RecoveryPolicyTest(unittest.TestCase):
    def test_both_conditions_required_to_stop_after_two_passes(self):
        marker = snapshot()
        self.assertFalse(recovery_decision([10, 10, 10], [marker] * 3, 2)['allowed'])
        self.assertTrue(recovery_decision([10, 10, 10], [marker, snapshot(['job']), snapshot(['job'])], 2)['allowed'])
        self.assertTrue(recovery_decision([10, 9, 9], [marker] * 3, 2)['allowed'])

    def test_four_pass_limit_and_order_independent_marker_comparison(self):
        a, b = snapshot(['a', 'b']), snapshot(['b', 'a'])
        self.assertEqual(recovery_decision([5, 4, 3, 2, 1], [a, b, a, b, a], 4)['reason'], 'recovery_limit')
        self.assertEqual(recovery_decision([5, 5, 5], [a, b, a], 2)['reason'], 'consecutive_non_progress')

    def test_missing_or_malformed_evidence_refused(self):
        for plans, markers, passes in [([1], [], 0), ([1, 1], [snapshot(), {}], 1),
                                       ([1], [snapshot()], 4), ([True], [snapshot()], 0),
                                       ([1], [snapshot(['x', 'x'])], 0)]:
            with self.subTest(plans=plans, passes=passes), self.assertRaises(ValueError):
                recovery_decision(plans, markers, passes)


if __name__ == '__main__':
    unittest.main()

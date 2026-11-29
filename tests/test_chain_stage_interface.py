import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from chain_stage_interface import evidence_prefix, validate_handoff


class StageInterfaceTest(unittest.TestCase):
    def test_distinct_attempts_and_actions_have_distinct_locations(self):
        keys = {evidence_prefix('sandboxkit', 'chain-1', 'capacity', action, n)
                for action in ('plan', 'deploy') for n in (1, 2)}
        self.assertEqual(len(keys), 4)
        self.assertIn('environments/sandboxkit/chains/chain-1/capacity/plan/1/', keys)
        self.assertEqual(evidence_prefix('hackathon-small', 'chain-1', 'esignet-journey', 'journey', 1),
                         'environments/hackathon-small/chains/chain-1/esignet-journey/journey/1/')
        self.assertEqual(evidence_prefix('hackathon-small', 'chain-1', 'vpn-journey', 'journey', 1),
                         'environments/hackathon-small/chains/chain-1/vpn-journey/journey/1/')

    def test_pause_and_resume_have_chain_scoped_plan_and_execution_evidence(self):
        for stage, action in (('pause', 'pause'), ('resume', 'resume')):
            with self.subTest(stage=stage):
                self.assertEqual(evidence_prefix('hackathon-small', 'chain-1', stage, 'plan', 1),
                                 f'environments/hackathon-small/chains/chain-1/{stage}/plan/1/')
                self.assertEqual(evidence_prefix('hackathon-small', 'chain-1', stage, action, 1),
                                 f'environments/hackathon-small/chains/chain-1/{stage}/{action}/1/')

    def test_rejects_unsafe_coordinates(self):
        for args in [('x/../y', 'c', 'capacity', 'plan', 1), ('x', '../c', 'capacity', 'plan', 1),
                     ('x', 'c', 'unknown', 'plan', 1), ('x', 'c', 'capacity', 'plan', True),
                     ('x', 'c', 'capacity', 'plan', 0)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                evidence_prefix(*args)

    def test_handoff_must_match_chain_and_digest(self):
        handoff = {'stage': 'capacity', 'action': 'plan', 'attempt': 1, 'review_sha256': 'a' * 64,
                   'evidence_prefix': evidence_prefix('sandboxkit', 'chain-1', 'capacity', 'plan', 1)}
        self.assertEqual(validate_handoff(handoff, 'sandboxkit', 'chain-1'), handoff)
        with self.assertRaises(ValueError):
            validate_handoff(handoff, 'sandboxkit', 'chain-2')
        with self.assertRaises(ValueError):
            validate_handoff(dict(handoff, review_sha256='x' * 64), 'sandboxkit', 'chain-1')
        with self.assertRaises(ValueError):
            validate_handoff(dict(handoff, extra=True), 'sandboxkit', 'chain-1')


if __name__ == '__main__':
    unittest.main()

"""Offline cancellation and reconciliation cases. These are not live proof; B1 in the plan is the live case."""
import datetime as dt
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_cancel
import chain_gate
import chain_ownership
import test_chain_cancel as cancel_tests
import test_chain_gate as gate_tests


class CancelTests(cancel_tests.ChainCancelTests):
    def test_the_browser_orchestrator_run_is_the_chain_run(self):
        run = dict(self.run, path='.github/workflows/sandbox-kit-orchestrator.yml')
        self.assertEqual('123456', chain_cancel.validate_run(
            self.chain, 'hackathon-small', self.ownership, self.state, self.authorization, run))

    def test_another_workflow_another_actor_or_a_finished_run_is_never_cancelled(self):
        for change in ({'path': '.github/workflows/sandbox-kit-inventory.yml'}, {'actor': {'login': 'someone-else'}},
                       {'status': 'completed'}, {'event': 'push'}, {'id': 999}):
            with self.subTest(change=change), self.assertRaises(chain_cancel.CancelFailure):
                chain_cancel.validate_run(self.chain, 'hackathon-small', self.ownership, self.state,
                                          self.authorization, dict(self.run, **change))

    def test_cancel_of_a_chain_owned_by_another_chain_is_refused_before_the_run_lookup(self):
        other = dict(self.ownership, chain_id='chain-999999')
        with self.assertRaises(chain_cancel.CancelFailure):
            chain_cancel.validate_scope(self.chain, 'hackathon-small', other, self.state, self.authorization)


for _name in [n for n in dir(cancel_tests.ChainCancelTests) if n.startswith('test_')]:
    setattr(CancelTests, _name, None)


class ReconcileTests(gate_tests.GateTests):
    def test_a_cancelled_mid_stage_attempt_stays_applying_and_is_never_replanned_or_replayed(self):
        gate_tests.Chain.stages = {'capacity': [['planned', 'authorized', 'applying']]}
        self.refused('attempt_in_progress', stage='capacity', action='plan')
        self.refused('plan_required', stage='capacity', action='deploy', review_sha256=gate_tests.REVIEW,
                     plan_sha256=gate_tests.PLAN, review_issued_at=gate_tests.NOW)
        self.assertEqual(gate_tests.Chain.transitions, [])

    def test_the_same_chain_can_plan_its_own_teardown_while_the_attempt_is_unfinished(self):
        gate_tests.Chain.stages = {'capacity': [['planned', 'authorized', 'applying']]}
        claims = gate_tests.Claims()
        result = self.gate(stage='teardown', action='plan', claims=claims)
        self.assertEqual((result['stage'], result['attempt'], result['claimed']), ('teardown', 1, False))
        self.assertEqual(claims.claimed, [])

    def test_a_live_owner_is_not_taken_over_by_a_resume_or_a_second_chain(self):
        gate_tests.Chain.stages = {'capacity': [['planned', 'authorized', 'applied']]}
        for stage, action in (('teardown', 'plan'), ('mosip', 'plan'), ('capacity', 'plan')):
            with self.subTest(stage=stage):
                self.refused('ownership', stage=stage, action=action, owner=gate_tests.Owner(fail=True))
        self.assertEqual(gate_tests.Chain.transitions, [])

    def test_an_expired_initial_authorization_refuses_everything_and_changes_nothing(self):
        gate_tests.Chain.stages = {'capacity': [['planned', 'authorized', 'applying']]}
        late = gate_tests.NOW + dt.timedelta(hours=73)
        claims = gate_tests.Claims()
        for stage, action, extra in (('teardown', 'plan', {}), ('capacity', 'plan', {}),
                                     ('teardown', 'teardown', {'review_sha256': gate_tests.REVIEW, 'plan_sha256': gate_tests.PLAN,
                                                                'review_issued_at': late})):
            with self.subTest(stage=stage, action=action):
                self.refused('scope', stage=stage, action=action, now=late, claims=claims, **extra)
        self.assertEqual((claims.claimed, gate_tests.Chain.transitions), ([], []))

    def test_a_review_older_than_its_lifetime_cannot_be_claimed_even_inside_the_authorization(self):
        gate_tests.Chain.stages = {'capacity': [['planned']]}
        issued = gate_tests.NOW - dt.timedelta(hours=49)
        self.refused('review', action='deploy', review_sha256=gate_tests.REVIEW, plan_sha256=gate_tests.PLAN, review_issued_at=issued)


for _name in [n for n in dir(gate_tests.GateTests) if n.startswith('test_')]:
    setattr(ReconcileTests, _name, None)


if __name__ == '__main__':
    unittest.main()

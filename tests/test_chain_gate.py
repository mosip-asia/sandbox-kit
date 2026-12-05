"""Tests for the gate every mutating stage entry point must pass."""
import datetime as dt
import copy
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_execution_record
import chain_gate
import chain_ownership
import kit_environments as ke

NOW = dt.datetime(2026, 11, 17, 12, 0, tzinfo=dt.timezone.utc)
SHA = 'a' * 40
REVIEW, PLAN = 'b' * 64, 'c' * 64


class Store:
    client, bucket, account_id = object(), 'bucket', '123456789012'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/k'
    storage_protection_verifier = staticmethod(lambda: True)

    def __init__(self, record):
        self.record = record

    def read(self, authorization_id):
        return self.record, 'v', 'd'


class Chain:
    """One shared fake of the chain state; transitions are recorded."""
    transitions = []
    stages = {}

    def __init__(self, *args, **kwargs):
        self.environment = args[4]

    def read(self):
        return ({'environment': self.environment, 'chain_id': 'chain-1', 'deployment_generation': 'gen-1',
                 'revision': SHA, 'sequence': 0, 'stages': Chain.stages}, '"etag"', 'ver')

    def transition(self, etag, **kwargs):
        Chain.transitions.append((etag, kwargs))


class Owner:
    def __init__(self, fail=False):
        self.fail = fail

    def require_owner(self, **kwargs):
        if self.fail:
            raise chain_ownership.OwnershipConflict('held')


class Claims:
    def __init__(self, fail=False):
        self.fail, self.claimed = fail, []

    def claim(self, record, expected, clock, *, storage_protection_verified):
        if self.fail:
            raise chain_execution_record.ExecutionRecordError('already claimed')
        assert storage_protection_verified is True and record == expected
        self.claimed.append(record)


class GateTests(unittest.TestCase):
    def setUp(self):
        Chain.transitions, Chain.stages = [], {}
        self.config = ke.load()
        self.env = next(e for e, v in self.config['environments'].items() if v['profile'] == 'hackathon')
        registered = ke.environment(self.env, self.config)
        self.record = dispatch.build_authorization(
            environment=self.env, lifecycle_scope='rehearsal-and-teardown', actor='operator',
            repository=self.config['github']['repository'], ref='refs/heads/' + self.config['github']['branch'],
            commit=SHA, run_id='1', config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(),
            lock_digests=dispatch._lock_digests(KIT), profile=registered['profile'],
            capabilities=dispatch._capabilities(self.env, self.config), now=NOW)
        self.actions = {'repository': self.config['github']['repository'],
                        'ref': 'refs/heads/' + self.config['github']['branch'], 'sha': SHA,
                        'actor': 'operator', 'triggering_actor': 'operator'}

    def gate(self, stage='capacity', action='plan', owner=None, claims=None, record=None, actions=None, now=NOW, **kw):
        return chain_gate.authorize(
            self.env, 'chain-1', stage, action, actions=actions or self.actions, now=now, config=self.config,
            store=Store(record or self.record), state_factory=Chain, ownership=owner or Owner(),
            claims=claims or Claims(), **kw)

    def refused(self, phase, **kw):
        with self.assertRaises(chain_gate.GateRefused) as caught:
            self.gate(**kw)
        self.assertEqual(str(caught.exception), phase)

    def test_plan_is_validated_for_a_new_attempt_and_claims_nothing(self):
        claims = Claims()
        result = self.gate(claims=claims)
        self.assertEqual((result['attempt'], result['claimed']), (1, False))
        self.assertEqual((claims.claimed, Chain.transitions), ([], []))

    def test_a_mutation_needs_a_planned_attempt_a_review_and_a_plan_digest(self):
        self.refused('plan_required', action='deploy', review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)
        Chain.stages = {'capacity': [['planned']]}
        self.refused('review', action='deploy')
        self.refused('review', action='deploy', review_sha256=REVIEW, plan_sha256=PLAN)

    def test_an_authorized_mutation_claims_once_and_advances_the_attempt(self):
        Chain.stages = {'capacity': [['planned']]}
        claims = Claims()
        result = self.gate(action='deploy', claims=claims, review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)
        self.assertEqual((result['attempt'], result['claimed']), (1, True))
        record = claims.claimed[0]
        self.assertEqual((record['stage'], record['action'], record['attempt'], record['commit']), ('capacity', 'deploy', 1, SHA))
        self.assertEqual(record['plan_sha256'], PLAN)
        etag, transition = Chain.transitions[0]
        self.assertEqual((etag, transition['status'], transition['attempt']), ('"etag"', 'authorized', 1))

    def test_pause_and_resume_have_separate_mutation_scopes(self):
        for stage, action in (('pause', 'pause'), ('resume', 'resume')):
            Chain.stages = {stage: [['planned']]}
            claims = Claims()
            result = self.gate(stage=stage, action=action, claims=claims,
                               review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)
            self.assertTrue(result['claimed'])
            self.assertEqual((claims.claimed[0]['stage'], claims.claimed[0]['action']), (stage, action))
        Chain.stages = {'capacity': [['planned']]}
        with self.assertRaises(chain_gate.GateRefused):
            self.gate(stage='capacity', action='pause', review_sha256=REVIEW,
                      plan_sha256=PLAN, review_issued_at=NOW)

    def test_later_public_entry_cleanup_uses_the_operation_scope(self):
        record = copy.deepcopy(self.record)
        record['id'] = 'chain-2'
        record['stages'] = {'public-entry': ['cleanup', 'plan']}
        record['completion_mode'] = 'retain'
        Chain.stages = {'public-entry': [['planned']]}
        result = self.gate(stage='public-entry', action='cleanup', record=record, operation='chain-2',
                           review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)
        self.assertTrue(result['claimed'])
        self.refused('scope', stage='public-entry', action='deploy', record=record, operation='chain-2',
                     review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)

    def test_small_vpn_journey_has_its_own_single_use_scope(self):
        Chain.stages = {'vpn-journey': [['planned']]}
        claims = Claims()
        result = self.gate(stage='vpn-journey', action='journey', claims=claims,
                           review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)
        self.assertTrue(result['claimed'])
        self.assertEqual((claims.claimed[0]['stage'], claims.claimed[0]['action']),
                         ('vpn-journey', 'journey'))

    def test_an_esignet_journey_is_a_single_use_mutation(self):
        Chain.stages = {'esignet-journey': [['planned']]}
        claims = Claims()
        config = copy.deepcopy(self.config)
        config['environments'][self.env]['optional_groups']['esignet'] = True
        registered = ke.environment(self.env, config)
        record = dispatch.build_authorization(
            environment=self.env, lifecycle_scope='rehearsal-and-teardown', actor='operator',
            repository=config['github']['repository'], ref='refs/heads/' + config['github']['branch'],
            commit=SHA, run_id='1', config_bytes=json.dumps(config).encode(),
            lock_digests=dispatch._lock_digests(KIT), profile=registered['profile'],
            capabilities=dispatch._capabilities(self.env, config), now=NOW)
        result = self.gate(stage='esignet-journey', action='journey', claims=claims, record=record,
                           review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)
        self.assertEqual((result['attempt'], result['claimed']), (1, True))
        self.assertEqual(claims.claimed[0]['action'], 'journey')
        self.assertEqual(Chain.transitions[0][1]['status'], 'authorized')

    def test_the_default_vpn_journey_is_a_single_use_mutation(self):
        Chain.stages = {'vpn-journey': [['planned']]}
        claims = Claims()
        result = self.gate(stage='vpn-journey', action='journey', claims=claims,
                           review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)
        self.assertEqual((result['attempt'], result['claimed']), (1, True))
        self.assertEqual(claims.claimed[0]['stage'], 'vpn-journey')
        self.assertEqual(Chain.transitions[0][1]['status'], 'authorized')

    def test_a_claim_conflict_refuses_and_leaves_the_state_alone(self):
        Chain.stages = {'capacity': [['planned']]}
        self.refused('claim', action='deploy', claims=Claims(fail=True), review_sha256=REVIEW,
                     plan_sha256=PLAN, review_issued_at=NOW)
        self.assertEqual(Chain.transitions, [])

    def test_other_actor_other_commit_or_other_ref_is_refused(self):
        for change in ({'actor': 'intruder'}, {'triggering_actor': 'intruder'}, {'sha': 'd' * 40}):
            with self.subTest(change=change):
                self.refused('authorization_read', actions={**self.actions, **change})
        self.refused('configuration', actions={**self.actions, 'ref': 'refs/heads/other'})

    def test_only_teardown_may_run_from_a_newer_commit(self):
        newer = {**self.actions, 'sha': 'd' * 40}
        for stage, action in (('capacity', 'plan'), ('capacity', 'deploy')):
            Chain.stages = {'capacity': [['planned']]} if action == 'deploy' else {}
            with self.subTest(stage=stage, action=action):
                self.refused('authorization_read', stage=stage, action=action, actions=newer,
                             review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)
        Chain.stages = {}
        self.assertEqual(self.gate(stage='teardown', action='plan', actions=newer)['attempt'], 1)
        self.refused('authorization_read', stage='teardown', action='plan', actions={**newer, 'sha': 'short'})
        self.refused('authorization_read', stage='teardown', action='plan', actions={**newer, 'actor': 'intruder'})
        Chain.stages = {'teardown': [['planned']]}
        result = self.gate(stage='teardown', action='teardown', actions=newer, claims=Claims(),
                           review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)
        self.assertEqual((result['attempt'], result['claimed']), (1, True))

    def test_an_action_outside_the_authorized_scope_is_refused(self):
        self.refused('scope', stage='verify', action='plan')          # verify is inspect, journey and verify only
        self.refused('scope', stage='capacity', action='teardown')    # teardown belongs to its own stage
        Chain.stages = {'teardown': [['planned']]}
        with self.assertRaises(chain_gate.GateRefused):
            self.gate(stage='verify', action='teardown', review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)

    def test_an_expired_authorization_or_review_is_refused(self):
        self.refused('scope', now=NOW + dt.timedelta(days=30))
        Chain.stages = {'capacity': [['planned']]}
        self.refused('review', action='deploy', review_sha256=REVIEW, plan_sha256=PLAN,
                     review_issued_at=NOW - dt.timedelta(hours=49))

    def test_recovery_attempts_are_bounded_by_the_authorization(self):
        applied = ['planned', 'authorized', 'applying', 'failed']
        Chain.stages = {'capacity': [applied] * 5}
        self.refused('scope', action='plan')   # attempt 6 is recovery pass 5; the limit is 4
        Chain.stages = {'capacity': [applied] * 4}
        self.assertEqual(self.gate(action='plan')['attempt'], 5)

    def test_only_attempts_that_reached_the_apply_count_as_recovery_passes(self):
        """Found live (chain-45256486141): a review that was never planned and a preflight that stopped first ended a chain that still had its whole budget."""
        applied, never = ['planned', 'authorized', 'applying', 'failed'], ['planned', 'expired']
        Chain.stages = {'capacity': [never] * 9}
        self.assertEqual(self.gate(action='plan')['attempt'], 10)                          # nine attempts that never applied: no pass used
        Chain.stages = {'capacity': [applied, applied, never, applied, never]}
        self.assertEqual(self.gate(action='plan')['attempt'], 6)                          # three applied attempts: pass 3 of 4
        Chain.stages = {'capacity': [applied] * 4 + [never]}
        self.assertEqual(self.gate(action='plan')['attempt'], 6)                          # four applied attempts: this is pass 4 of 4, still allowed
        Chain.stages = {'capacity': [applied] * 5 + [never]}
        self.refused('scope', action='plan')                                              # five applied attempts: pass 5 exceeds the limit
        self.assertEqual(chain_gate.applied_before([applied, never, applied], 4), 2)
        self.assertEqual(chain_gate.applied_before([], 1), 0)

    def test_an_unfinished_attempt_blocks_a_new_plan(self):
        Chain.stages = {'capacity': [['planned', 'authorized']]}
        self.refused('attempt_in_progress', action='plan')

    def test_a_chain_that_no_longer_owns_the_environment_is_refused(self):
        self.refused('ownership', owner=Owner(fail=True))


class WorkflowWiringTests(unittest.TestCase):
    def test_the_stage_workflow_gates_every_mutating_action_before_it_runs_anything(self):
        text = (KIT / '.github/workflows/sandbox-kit-reference-stages.yml').read_text()
        gate = text.index('Chain gate (authorization, ownership, single-use execution claim)')
        self.assertLess(text.index('configure-aws-credentials'), gate)
        self.assertLess(gate, text.index('Restore protected stage inputs'))
        self.assertLess(gate, text.index('Initialize existing state backend and run guarded reviewed stage'))
        line = next(l for l in text.splitlines() if 'contains(fromJSON(' in l and 'inputs.action' in l)
        gated = set(__import__('re').findall(r'"([a-z-]+)"', line))
        mutating = {'deploy', 'reapply', 'recover', 'cleanup', 'pause', 'resume', 'destroy',
                    'prepare-esignet'}
        self.assertEqual(gated, mutating)
        self.assertIn('chain_gate.py', text)
        self.assertIn('has no authorized chain meaning', text)
        chain = (KIT / 'scripts/operations/stage_chain.py').read_text()
        self.assertIn("'chain_gate.py'", chain)
        self.assertIn("'chain_plan_evidence.py'", chain)
        self.assertIn("'chain_journey_evidence.py'", chain)
        self.assertIn("'smoke-public-entry'", chain)
        self.assertIn("'public-entry-smoke'", chain)


if __name__ == '__main__':
    unittest.main()


class PublicEntryGate(unittest.TestCase):
    """A deployed RDI chain's authorization lists the public-entry stage (plan, deploy, cleanup); the gate must carry the entry through
    prepare, publish and removal as repeatable attempts, and allow only the cleanup to run at a later fixed commit."""
    NEWER = 'd' * 40
    APPLIED = ['planned', 'authorized', 'applying', 'applied', 'verified']

    def setUp(self):
        Chain.transitions, Chain.stages = [], {}
        self.config = ke.load()
        self.env = ke.reference()['id']
        self.actions = {'repository': self.config['github']['repository'], 'ref': 'refs/heads/' + self.config['github']['branch'],
                        'sha': SHA, 'actor': 'operator', 'triggering_actor': 'operator'}
        self.record = self.authorization('rehearsal-and-teardown')
        self.mutation = dict(review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)

    def authorization(self, scope):
        return dispatch.build_authorization(
            environment=self.env, lifecycle_scope=scope, actor='operator', repository=self.config['github']['repository'],
            ref='refs/heads/' + self.config['github']['branch'], commit=SHA, run_id='1',
            config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(), lock_digests=dispatch._lock_digests(KIT),
            profile=ke.environment(self.env, self.config)['profile'], capabilities=dispatch._capabilities(self.env, self.config), now=NOW,
            public_applications=('register-id', 'iam'))

    def gate(self, stage='public-entry', action='plan', record=None, actions=None, **kw):
        return chain_gate.authorize(self.env, 'chain-1', stage, action, actions=actions or self.actions, now=NOW, config=self.config,
                                    store=Store(record or self.record), state_factory=Chain, ownership=Owner(), claims=Claims(), **kw)

    def refused(self, phase, **kw):
        with self.assertRaises(chain_gate.GateRefused) as caught:
            self.gate(**kw)
        self.assertEqual(str(caught.exception), phase)

    def newer(self):
        return dict(self.actions, sha=self.NEWER)

    def test_the_deploy_authorization_lists_the_three_public_entry_actions(self):
        self.assertEqual(self.record['stages']['public-entry'], ['cleanup', 'deploy', 'plan'])

    def test_prepare_publish_and_removal_are_three_repeatable_attempts(self):
        # prepare and publish both run as `deploy`, removal as `cleanup`; each new attempt may follow an applied and verified one
        for attempts, expected in (([], 1), ([self.APPLIED], 2), ([self.APPLIED, self.APPLIED], 3)):
            with self.subTest(attempts=len(attempts)):
                Chain.stages = {'public-entry': copy.deepcopy(attempts)}
                self.assertEqual(self.gate(action='plan')['attempt'], expected)
        Chain.stages = {'public-entry': [self.APPLIED, self.APPLIED, ['planned']]}
        result = self.gate(action='cleanup', **self.mutation)
        self.assertEqual((result['attempt'], result['claimed']), (3, True))

    def test_a_new_plan_is_refused_while_the_previous_attempt_is_still_open(self):
        Chain.stages = {'public-entry': [['planned', 'authorized', 'applying']]}
        self.refused('attempt_in_progress', action='plan')

    def test_only_a_cleanup_may_run_at_a_later_fixed_commit_and_only_after_an_apply(self):
        Chain.stages = {'public-entry': [['planned', 'authorized', 'applying', 'failed'], ['planned']]}
        self.assertEqual(self.gate(action='cleanup', actions=self.newer(), **self.mutation)['attempt'], 2)
        Chain.stages = {'public-entry': [['planned', 'failed'], ['planned']]}   # nothing was ever applied before the cleanup
        with self.assertRaises(chain_gate.GateRefused):
            self.gate(action='cleanup', actions=self.newer(), **self.mutation)
        Chain.stages = {'public-entry': [self.APPLIED, ['planned']]}
        with self.assertRaises(chain_gate.GateRefused):
            self.gate(action='deploy', actions=self.newer(), **self.mutation)  # creating needs the authorized commit

    def test_the_same_allowance_covers_the_smoke_chain_it_replaced(self):
        smoke = self.authorization('public-entry-smoke')
        self.assertEqual(smoke['stages'], {'public-entry': ['cleanup', 'deploy', 'plan']})
        Chain.stages = {'public-entry': [['planned', 'authorized', 'applying', 'applied'], ['planned']]}
        self.assertEqual(self.gate(action='cleanup', record=smoke, actions=self.newer(), **self.mutation)['attempt'], 2)

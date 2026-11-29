"""The gate with and without a development continuation: normal authorizations are untouched, a continuation is held to the same rules.

REAL: chain_gate.authorize (both paths), chain_authorization.validate, the real authorization builder, dev_continuation. SIMULATED: the stores (the fakes of
tests/test_chain_gate.py, plus a binding store). The normal path is also compared, outside the repository, with the gate as it was before this change."""
import copy
import datetime as dt
from pathlib import Path
import sys
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_gate
import dev_continuation as dc
import kit_environments as ke
from test_chain_gate import Chain, Claims, Owner

NOW = dt.datetime(2026, 11, 23, 12, 0, tzinfo=dt.timezone.utc)
SETUP, FIX = 'a' * 40, 'b' * 40
REVIEW, PLAN = 'b' * 64, 'c' * 64
CONFIG = ke.load()
ENV = ke.reference_identity()['id']


def authorization(run_id, commit, now):
    registered = ke.environment(ENV, CONFIG)
    return dispatch.build_authorization(
        environment=ENV, lifecycle_scope='rehearsal-and-teardown', actor='operator', repository=CONFIG['github']['repository'],
        ref='refs/heads/' + CONFIG['github']['branch'], commit=commit, run_id=run_id, config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(),
        lock_digests=dispatch._lock_digests(KIT), profile=registered['profile'], capabilities=dispatch._capabilities(ENV, CONFIG), now=now)


class Store:
    """Authorization store holding more than one record, like the real one (by id)."""
    client, bucket, account_id = object(), 'bucket', '123456789012'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/k'
    storage_protection_verifier = staticmethod(lambda: True)

    def __init__(self, *records):
        self.records = {record['id']: record for record in records}

    def read(self, authorization_id):
        return self.records[authorization_id], 'v', 'd'


class Bindings:
    def __init__(self, *bindings):
        self.bindings = {b['authorization_id']: b for b in bindings}

    def read(self, authorization_id):
        return self.bindings[authorization_id]


class Case(unittest.TestCase):
    def setUp(self):
        Chain.transitions, Chain.stages = [], {}
        self.setup_auth = authorization('1', SETUP, NOW - dt.timedelta(hours=5))
        self.auth = authorization('2', FIX, NOW - dt.timedelta(hours=1))
        self.binding = {'schema': 1, 'environment': ENV, 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'setup_revision': SETUP,
                        'authorization_id': 'chain-2', 'commit': FIX, 'bound_at': '2026-11-23T11:00:00Z', 'session_expires_at': '2026-11-25T12:00:00Z'}
        self.normal_actions = {'repository': CONFIG['github']['repository'], 'ref': 'refs/heads/' + CONFIG['github']['branch'], 'sha': SETUP,
                               'actor': 'operator', 'triggering_actor': 'operator'}
        self.fix_actions = dict(self.normal_actions, sha=FIX)

    def normal(self, stage='platform', action='plan', actions=None, now=NOW, owner=None, claims=None, record=None, **kw):
        return chain_gate.authorize(ENV, 'chain-1', stage, action, actions=actions or self.normal_actions, now=now, config=CONFIG,
                                    store=Store(record or self.setup_auth), state_factory=Chain, ownership=owner or Owner(), claims=claims or Claims(), **kw)

    def continued(self, stage='platform', action='plan', now=NOW, owner=None, claims=None, binding=None, actions=None, **kw):
        return chain_gate.authorize(ENV, 'chain-1', stage, action, actions=actions or self.fix_actions, now=now, config=CONFIG,
                                    store=Store(self.setup_auth, self.auth), state_factory=Chain, ownership=owner or Owner(), claims=claims or Claims(),
                                    continuation={'authorization_id': 'chain-2', 'binding_store': Bindings(binding or self.binding)}, **kw)

    def refused(self, label, call):
        with self.assertRaises(chain_gate.GateRefused) as caught:
            call()
        self.assertEqual(str(caught.exception), label)


@unittest.skipUnless(Path(__file__).with_name('test_chain_gate.py').is_file(), 'needs the existing gate tests')
class Normal(Case):
    """The normal path never reaches the continuation code, and still means what it meant."""
    def setUp(self):
        super().setUp()
        patch = mock.patch.object(dc, 'authorize', side_effect=AssertionError('the continuation code ran on a normal authorization'))
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_normal_plan_and_a_normal_mutation_never_touch_the_continuation_code(self):
        self.assertEqual(self.normal(stage='capacity')['attempt'], 1)
        Chain.stages = {'capacity': [['planned']]}
        claims = Claims()
        result = self.normal(stage='capacity', action='deploy', claims=claims, review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)
        self.assertEqual((result['attempt'], result['claimed'], claims.claimed[0]['authorization_id'], claims.claimed[0]['commit']), (1, True, 'chain-1', SETUP))

    def test_the_default_of_the_new_argument_is_none_and_the_chain_cli_is_unchanged(self):
        import inspect
        self.assertIsNone(inspect.signature(chain_gate.authorize).parameters['continuation'].default)
        self.assertIsNone(chain_gate.continuation_from_environment(object(), 'sandboxkit', env={}))
        self.assertIsNone(chain_gate.continuation_from_environment(object(), 'sandboxkit', env={'KIT_CONTINUATION_AUTHORIZATION_ID': ''}))

    def test_a_normal_command_line_run_opens_no_store_itself_and_passes_no_continuation(self):
        import io
        from unittest import mock
        seen = {}
        env = {'GITHUB_REPOSITORY': 'o/r', 'GITHUB_REF': 'refs/heads/main', 'GITHUB_SHA': 'a' * 40, 'GITHUB_ACTOR': 'u', 'GITHUB_TRIGGERING_ACTOR': 'u'}
        def fake(*args, **kwargs):
            seen.update(kwargs)
            return {'attempt': 1}
        with mock.patch.dict('os.environ', env, clear=True), mock.patch.object(chain_gate, 'authorize', fake), \
                mock.patch.object(dispatch, 'authorization_store', side_effect=AssertionError('a normal run must not open the store before authorize')), \
                mock.patch('sys.stdout', io.StringIO()):
            chain_gate.main(['--environment', 'sandboxkit', '--chain-id', 'chain-1', '--stage', 'platform', '--action', 'plan'])
        self.assertEqual((seen['store'], seen['continuation']), (None, None))

    def test_a_normal_run_at_another_commit_is_still_refused_and_teardown_alone_may_run_from_a_newer_commit(self):
        self.refused('authorization_read', lambda: self.normal(actions=self.fix_actions))
        Chain.stages = {'platform': [['planned', 'failed']]}
        self.assertEqual(self.normal(stage='teardown', action='plan', actions=self.fix_actions)['attempt'], 1)

    def test_a_normal_run_is_not_given_a_continuations_authorization(self):
        self.refused('authorization_read', lambda: chain_gate.authorize(ENV, 'chain-2', 'platform', 'plan', actions=self.normal_actions, now=NOW, config=CONFIG,
                                                                       store=Store(self.setup_auth, self.auth), state_factory=Chain, ownership=Owner(), claims=Claims()))


class Continuation(Case):
    def test_a_continuation_authorizes_under_its_own_authorization_against_the_held_chains_state_and_claims_once(self):
        Chain.stages = {'platform': [['planned']]}
        claims = Claims()
        result = self.continued(action='deploy', claims=claims, review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)
        self.assertEqual((result['attempt'], result['claimed'], result['authorization_id']), (1, True, 'chain-2'))
        record = claims.claimed[0]
        self.assertEqual((record['authorization_id'], record['commit'], record['generation'], record['stage']), ('chain-2', FIX, 'gen-1', 'platform'))
        etag, transition = Chain.transitions[0]
        self.assertEqual((transition['chain_id'], transition['revision'], transition['status'], transition['attempt']), ('chain-1', SETUP, 'authorized', 1))

    def test_the_commit_binding_still_holds_the_continuation_runs_at_exactly_its_authorized_commit(self):
        self.refused('continuation_authorization_not_for_this_commit_and_actor', lambda: self.continued(actions=self.normal_actions))     # the setup commit
        self.refused('continuation_authorization_not_for_this_commit_and_actor', lambda: self.continued(actions=dict(self.fix_actions, sha='c' * 40)))
        self.refused('continuation_authorization_not_for_this_commit_and_actor', lambda: self.continued(actions=dict(self.fix_actions, actor='someone', triggering_actor='someone')))

    def test_a_continuation_cannot_take_over_a_live_owner_and_never_writes_ownership(self):
        Chain.stages = {'platform': [['planned']]}
        claims = Claims()
        self.refused('continuation_ownership', lambda: self.continued(action='deploy', owner=Owner(fail=True), claims=claims, review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW))
        self.assertEqual((claims.claimed, Chain.transitions), ([], []))                # nothing claimed, nothing advanced
        owner = Owner()
        Chain.stages = {}
        self.continued(owner=owner)
        self.assertFalse([name for name in dir(owner) if name in ('acquire', 'release')])      # the gate has no way to change ownership: the fake does not even offer it

    def test_a_plan_or_a_claim_cannot_be_reused(self):
        Chain.stages = {'platform': [['planned']]}
        claims = Claims()
        self.continued(action='deploy', claims=claims, review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)
        Chain.transitions.clear()
        self.refused('continuation_claim', lambda: self.continued(action='deploy', claims=Claims(fail=True), review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW))
        self.assertEqual([t[1]['status'] for t in Chain.transitions], ['failed'])              # the spent attempt is ended; nothing is authorized
        Chain.stages = {'platform': [['planned', 'authorized', 'applying', 'failed']]}
        self.refused('continuation_plan_required', lambda: self.continued(action='deploy', review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW))   # the failed attempt's plan is spent
        Chain.stages = {'platform': [['planned', 'authorized', 'applying', 'failed'], ['planned']]}
        state = {'environment': ENV, 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'revision': SETUP, 'sequence': 0, 'stages': Chain.stages}
        self.assertRaises(dc.ContinuationRefused, lambda: dc.authorize(
            self.binding, 'platform', 'deploy', now=NOW, actions=self.fix_actions, authorization=self.auth, state=state, etag='e', ownership=Owner(), claims=Claims(),
            transition=lambda *a, **k: None, storage_protection_verified=True, read_state=lambda: (state, 'e'), conflict_error=ValueError,
            review_sha256='d' * 64, plan_sha256=PLAN, review_issued_at=NOW, consumed_plans={PLAN}))

    def test_a_binding_for_another_chain_or_environment_is_refused(self):
        self.refused('continuation_binding_not_for_this_chain', lambda: self.continued(binding=dict(self.binding, chain_id='chain-9')))
        self.refused('continuation_binding_not_for_this_chain', lambda: self.continued(binding=dict(self.binding, environment='other')))

    def test_the_session_expiry_ends_continuations(self):
        self.refused('continuation_session_expired', lambda: self.continued(now=NOW + dt.timedelta(hours=48)))

    def test_a_protection_attestation_that_fails_is_passed_to_the_claim_writer_as_the_normal_gate_passes_it(self):
        Chain.stages = {'platform': [['planned']]}
        class Strict(Claims):
            def claim(self, record, expected, clock, *, storage_protection_verified):
                if storage_protection_verified is not True:
                    raise ValueError('unverified')
                super().claim(record, expected, clock, storage_protection_verified=storage_protection_verified)
        store = Store(self.setup_auth, self.auth)
        store.storage_protection_verifier = staticmethod(lambda: False)
        self.refused('continuation_claim', lambda: chain_gate.authorize(ENV, 'chain-1', 'platform', 'deploy', actions=self.fix_actions, now=NOW, config=CONFIG, store=store,
                     state_factory=Chain, ownership=Owner(), claims=Strict(), continuation={'authorization_id': 'chain-2', 'binding_store': Bindings(self.binding)},
                     review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW))


class Teardown(Case):
    """Teardown never depends on a continuation, and its one cliff is named."""
    def test_the_normal_teardown_gate_still_works_after_failed_continuations_at_any_newer_commit(self):
        for platform in ([['planned', 'failed']], [['planned', 'authorized', 'applying', 'failed']], [['planned', 'authorized', 'applying', 'failed']] * 3):
            Chain.stages = {'platform': platform}
            result = self.normal(stage='teardown', action='plan', actions=dict(self.normal_actions, sha='d' * 40))
            self.assertEqual(result['stage'], 'teardown')

    def test_the_normal_teardown_gate_refuses_once_the_72_hour_authorization_expired_which_is_the_cliff_finish_names(self):
        late = NOW + dt.timedelta(hours=100)
        self.refused('scope', lambda: self.normal(stage='teardown', action='plan', now=late))
        held = dc.hold({'environment': ENV, 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'revision': SETUP, 'sequence': 0,
                        'stages': {s: [['planned', 'authorized', 'applying', 'applied']] for s in dc.PRESERVED}},
                       self.setup_auth, {s: {'o': '%064x' % (i + 1)} for i, s in enumerate(dc.PRESERVED)}, '%064x' % 9, NOW - dt.timedelta(hours=4))
        owner = {'schema': 1, 'environment': ENV, 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'revision': SETUP, 'authorization_id': 'chain-1'}
        state = {'chain_id': 'chain-1', 'stages': {}}
        self.assertEqual(dc.finish(held, now=late, ownership=owner, state=state), {'path': 'fresh_cleanup_authorization', 'available': True})
        self.assertEqual(dc.finish(held, now=NOW, ownership=owner, state=state), {'path': 'reviewed_teardown', 'available': True})
        self.assertEqual(held['deadline'], {'kind': 'manual', 'enforced_automatically': False, 'after_deadline': 'continuations_refused_teardown_only'})

    def test_the_older_cleanup_authorization_proposal_stays_unwired_the_dev_cleanup_workflow_uses_a_fresh_authorization_instead(self):
        source = (KIT / 'scripts/operations/chain_cleanup_authorization.py').read_text()
        self.assertIn('NOT WIRED INTO ANY WORKFLOW', source)
        for workflow in (KIT / '.github/workflows').glob('*.yml'):
            self.assertNotIn('chain_cleanup_authorization', workflow.read_text(), workflow.name)


if __name__ == '__main__':
    unittest.main()

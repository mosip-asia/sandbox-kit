"""The proposed cleanup-only authorization for an expired chain, and proof the normal gate is unchanged."""
import copy
import datetime as dt
import hashlib
import sys
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_cleanup_authorization as cc
import chain_state_store
import cleanup_evidence as ce
import cleanup_fixtures as fx
import chain_gate
import kit_environments as ke
from test_chain_gate import Chain, Claims, Owner, Store, REVIEW, PLAN, SHA

ISSUED = dt.datetime(2026, 11, 10, 12, 0, tzinfo=dt.timezone.utc)
EXPIRED = ISSUED + dt.timedelta(hours=72)
NOW = EXPIRED + dt.timedelta(hours=30)          # well after the parent expired
RUN = '777'
CLEANUP = 'cleanup-' + RUN
CONFIG_BYTES = (KIT / 'sandbox-kit.config.json').read_bytes()
LOCKS = dispatch._lock_digests(KIT)
APPLIED = {'capacity': [['planned', 'authorized', 'applying', 'applied']], 'hosts': [['planned', 'authorized', 'applying', 'failed']],
           'teardown': [['planned']]}


class Reader:
    def __init__(self, record, sha=None):
        self.record, self.sha = record, sha

    def read(self, _id):
        return self.record, 'v', self.sha or cc.digest(self.record)


class State:
    def __init__(self, stages, **over):
        self.state = {'environment': 'ENV', 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'revision': SHA,
                      'sequence': 0, 'stages': stages}
        self.state.update(over)
        self.transitions = []

    def read(self):
        return self.state, '"etag"', 'ver'

    def transition(self, etag, **kwargs):
        self.transitions.append((etag, kwargs))


class Sources:
    """The adapters the gate reads its evidence from. Hooks let a test change the world between the reads."""

    def __init__(self, cfg, env, review, plan, now, **aws_kw):
        self.cfg, self.env, self.review, self.plan, self.now, self.aws_kw = cfg, env, review, plan, now, aws_kw
        self.plan_reads = self.inventory_reads = 0
        self.after_first_inventory = None

    def saved_plan(self, review_sha256, plan_sha256):
        self.plan_reads += 1
        return self.review, self.plan

    def inventory(self, now):
        self.inventory_reads += 1
        snapshot = ce.observe(self.env, self.cfg, fx.fake_aws(self.cfg, self.env, **self.aws_kw), self.now)
        if self.inventory_reads == 1 and self.after_first_inventory:
            self.after_first_inventory()
        return snapshot


class Approvals:
    def __init__(self, record):
        self.record, self.reads, self.change_after = record, 0, None

    def read(self, _id):
        self.reads += 1
        if self.change_after and self.reads > self.change_after:
            return self.record, 'v2', 'f' * 64
        return self.record, 'v1', cc.digest(self.record)


class Owner:
    def __init__(self, fail=False, versions=('own-v1',)):
        self.fail, self.versions, self.calls = fail, list(versions), 0

    def require_owner(self, **kwargs):
        if self.fail:
            raise ValueError('held elsewhere')
        version = self.versions[min(self.calls, len(self.versions) - 1)]
        self.calls += 1
        return version


class ConditionalState:
    """The chain state with the real transition rules and a real conditional write (etag), plus failure injection."""

    def __init__(self, stages, environment):
        self.state = {'environment': environment, 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'revision': SHA,
                      'sequence': sum(len(h) for a in stages.values() for h in a), 'stages': copy.deepcopy(stages)}
        self.etag, self.fail, self.before_write, self.writes = 1, None, None, []

    def read(self):
        return copy.deepcopy(self.state), '"e%d"' % self.etag, 'v'

    def transition(self, expected_etag, *, chain_id, deployment_generation, revision, stage, attempt, status):
        if self.before_write:
            hook, self.before_write = self.before_write, None
            hook()
        if expected_etag != '"e%d"' % self.etag:
            raise chain_state_store.ConflictError('Chain state has changed')
        if self.fail == 'error':
            self.fail = None
            raise OSError('storage unavailable')                       # nothing was written
        history = self.state['stages'][stage]
        if attempt != len(history) or status not in chain_state_store.TRANSITIONS[history[-1][-1]]:
            raise ValueError('Illegal transition')
        history[-1].append(status)
        self.state['sequence'] += 1
        self.etag += 1
        self.writes.append((stage, attempt, status))
        if self.fail == 'lost_reply':
            self.fail = None
            raise OSError('reply lost after the write landed')


class SingleUseClaims:
    """Claims keyed as the real store keys them: authorization id, environment, generation, stage, action, attempt."""

    def __init__(self):
        self.keys, self.claimed, self.on_claim = set(), [], None

    def claim(self, record, expected, clock, *, storage_protection_verified):
        key = tuple(record[k] for k in ('authorization_id', 'environment', 'generation', 'stage', 'action', 'attempt'))
        if key in self.keys:
            raise ValueError('already claimed')
        self.keys.add(key)
        self.claimed.append(record)
        if self.on_claim:
            self.on_claim()


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.config = fx.config()
        self.env = fx.environment(self.config)
        registered = ke.environment(self.env, self.config)
        self.parent = dispatch.build_authorization(
            environment=self.env, lifecycle_scope='rehearsal-and-teardown', actor='operator',
            repository=self.config['github']['repository'], ref='refs/heads/' + self.config['github']['branch'],
            commit=SHA, run_id='1', config_bytes=CONFIG_BYTES, lock_digests=LOCKS, profile=registered['profile'],
            capabilities=dispatch._capabilities(self.env, self.config), now=ISSUED)
        self.parent['id'] = 'chain-1'
        self.actions = {'repository': self.config['github']['repository'], 'ref': 'refs/heads/' + self.config['github']['branch'],
                        'sha': 'd' * 40, 'actor': 'operator', 'triggering_actor': 'operator'}   # a newer commit
        self.state = State(copy.deepcopy(APPLIED), environment=self.env)
        self.record = cc.build(self.parent, cc.digest(self.parent), self.state.state, run_id=RUN, actions=self.actions,
                               config_bytes=CONFIG_BYTES, lock_digests=LOCKS, now=NOW)
        self.review_at = NOW + dt.timedelta(minutes=5)
        self.later = NOW + dt.timedelta(minutes=20)
        self.set_plan(fx.machines_changes(self.config, self.env))
        self.claims, self.owner = Claims(), Owner()
        self.live = [[]]

    def set_plan(self, changes):
        self.plan_bytes = fx.plan_bytes(changes)
        self.review_bytes = fx.review_bytes(self.plan_bytes, PLAN, self.actions['sha'])
        self.review_sha = ce.sha256(self.review_bytes)
        self.approval = {'schema': 1, 'cleanup_id': CLEANUP, 'review_sha256': self.review_sha, 'plan_sha256': PLAN,
                         'approved_by': 'operator', 'approved_at': cc.stamp(NOW + dt.timedelta(minutes=10))}
        self.sources = Sources(self.config, self.env, self.review_bytes, self.plan_bytes, self.later)
        self.approvals = Approvals(self.approval)

    def runs(self):
        return lambda: self.live.pop(0) if len(self.live) > 1 else self.live[0]

    def authorize(self, stage='teardown', action='teardown', **over):
        args = dict(actions=self.actions, now=self.later, config=self.config, parent_store=Reader(self.parent),
                    cleanup_store=Reader(self.record), approval_store=self.approvals, state_factory=lambda: self.state,
                    ownership=self.owner, claims=self.claims, live_runs=self.runs(), prior_cleanups=[CLEANUP], sources=self.sources,
                    review_sha256=self.review_sha, plan_sha256=PLAN, review_issued_at=self.review_at,
                    config_bytes=CONFIG_BYTES, lock_digests=LOCKS)
        args.update(over)
        return cc.authorize(self.env, CLEANUP, stage, action, **args)

    def refused(self, phase, *a, **kw):
        with self.assertRaises(cc.CleanupRefused) as caught:
            self.authorize(*a, **kw)
        self.assertEqual(str(caught.exception), phase)

    # --- the exception works, exactly as scoped -------------------------------------------------------------------
    def test_a_fresh_cleanup_binds_the_same_chain_owner_generation_commit_review_plan_and_claims_once(self):
        result = self.authorize()
        self.assertEqual((result['claimed'], result['attempt'], result['stage'], result['action']), (True, 1, 'teardown', 'teardown'))
        claimed = self.claims.claimed[0]
        self.assertEqual((claimed['authorization_id'], claimed['generation'], claimed['commit'], claimed['review_sha256'],
                          claimed['plan_sha256']), (CLEANUP, 'gen-1', 'd' * 40, self.review_sha, PLAN))
        etag, transition = self.state.transitions[0]
        self.assertEqual((transition['status'], transition['stage'], transition['revision']), ('authorized', 'teardown', SHA))

    def test_the_planning_step_claims_nothing_and_audit_is_in_scope(self):
        self.state.state['stages']['teardown'] = [['failed']]
        result = self.authorize(action='plan', review_sha256=None, plan_sha256=None, review_issued_at=None)
        self.assertEqual((result['claimed'], result['attempt']), (False, 2))
        self.assertEqual(self.claims.claimed, [])
        self.assertFalse(self.authorize(stage='audit', action='audit')['claimed'])

    # --- it never authorizes anything but cleanup -----------------------------------------------------------------
    def test_no_deployment_or_other_mutation_is_in_scope(self):
        for stage, action in (('capacity', 'deploy'), ('hosts', 'recover'), ('platform', 'deploy'), ('mosip', 'deploy'),
                              ('pause', 'pause'), ('resume', 'resume'), ('vpn-journey', 'journey'), ('teardown', 'delete-data'),
                              ('teardown', 'deploy'), ('capacity', 'plan')):
            with self.subTest(stage=stage, action=action):
                self.refused('scope', stage=stage, action=action)
        self.assertEqual(self.claims.claimed, [])

    def test_a_record_that_widens_the_scope_or_lifetime_is_invalid(self):
        for mutate in (lambda r: r['stages'].update(capacity=['deploy']), lambda r: r['stages']['teardown'].append('delete-data'),
                       lambda r: r.update(expires_at=cc.stamp(cc.moment(r['issued_at']) + dt.timedelta(hours=7))),
                       lambda r: r.update(kind='initial'), lambda r: r.update(extra='x')):
            record = copy.deepcopy(self.record)
            mutate(record)
            with self.subTest(record=record), self.assertRaises(ValueError):
                cc.validate_record(record)
            self.record = record
            self.refused('cleanup_read')
            self.record = copy.deepcopy(self.record)

    def test_the_normal_gate_still_refuses_an_expired_authorization_for_everything_including_teardown(self):
        for stage, action in (('capacity', 'deploy'), ('teardown', 'teardown'), ('capacity', 'plan')):
            Chain.stages = {stage: [['planned']]}
            with self.subTest(stage=stage, action=action), self.assertRaises(chain_gate.GateRefused):
                chain_gate.authorize(self.env, 'chain-1', stage, action, actions=dict(self.actions, sha=SHA), now=NOW,
                                     config=self.config, store=Store(self.parent), state_factory=Chain, ownership=Owner(),
                                     claims=Claims(), review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=NOW)

    def test_a_cleanup_record_is_never_accepted_by_the_normal_gate(self):
        Chain.stages = {'capacity': [['planned']]}
        with self.assertRaises(chain_gate.GateRefused):
            chain_gate.authorize(self.env, 'chain-1', 'capacity', 'deploy', actions=dict(self.actions, sha=self.record['commit']),
                                 now=self.later, config=self.config, store=Store(self.record), state_factory=Chain,
                                 ownership=Owner(), claims=Claims(), review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=self.later)

    # --- the minting rules -----------------------------------------------------------------------------------------
    def test_minting_refuses_a_live_authorization_a_chain_that_applied_nothing_and_a_foreign_actor(self):
        kw = dict(run_id=RUN, actions=self.actions, config_bytes=CONFIG_BYTES, lock_digests=LOCKS)
        with self.assertRaises(ValueError):
            cc.build(self.parent, cc.digest(self.parent), self.state.state, now=EXPIRED - dt.timedelta(seconds=1), **kw)
        with self.assertRaises(ValueError):
            cc.build(self.parent, cc.digest(self.parent), State({'capacity': [['planned', 'authorized']]}, environment=self.env).state, now=NOW, **kw)
        with self.assertRaises(ValueError):
            cc.build(self.parent, cc.digest(self.parent), self.state.state, now=NOW, **dict(kw, actions=dict(self.actions, actor='intruder')))

    def test_a_cleanup_minted_before_the_parent_expired_or_already_expired_is_refused(self):
        self.record['issued_at'] = cc.stamp(EXPIRED - dt.timedelta(hours=1))
        self.record['expires_at'] = cc.stamp(EXPIRED + dt.timedelta(hours=5))
        self.refused('lifetime')
        self.record = cc.build(self.parent, cc.digest(self.parent), self.state.state, run_id=RUN, actions=self.actions,
                               config_bytes=CONFIG_BYTES, lock_digests=LOCKS, now=NOW)
        self.refused('lifetime', now=NOW + dt.timedelta(hours=6, seconds=1))

    def test_while_the_parent_is_live_the_exception_is_unavailable(self):
        self.refused('parent_not_expired', now=EXPIRED - dt.timedelta(minutes=1))

    # --- binding ---------------------------------------------------------------------------------------------------
    def test_identity_commit_sources_and_parent_must_match(self):
        self.refused('actor', actions=dict(self.actions, actor='someone'))
        self.refused('actor', actions=dict(self.actions, triggering_actor='someone'))
        self.refused('commit', actions=dict(self.actions, sha='e' * 40))
        self.refused('commit', config_bytes=CONFIG_BYTES + b' ')
        self.refused('commit', lock_digests={'x': '0' * 64})
        self.refused('parent', parent_store=Reader(self.parent, sha='f' * 64))
        other = dict(self.parent, actor='another')
        self.refused('parent', parent_store=Reader(other, sha=cc.digest(other)))

    # --- live owner, foreign owner, stale state, foreign resources --------------------------------------------------
    def test_a_live_run_or_a_foreign_or_released_owner_is_refused(self):
        self.refused('live_owner', live_runs=lambda: ['44862485299'])
        from test_chain_gate import Owner as O
        self.owner = O(fail=True)
        self.refused('ownership')
        self.assertEqual(self.claims.claimed, [])

    def test_stale_or_different_state_is_refused(self):
        self.state.state['stages']['hosts'] = [['planned', 'authorized', 'applying', 'applied']]   # changed since minting
        self.refused('chain_state')
        self.state.state['stages']['hosts'] = copy.deepcopy(APPLIED['hosts'])
        self.state.state['deployment_generation'] = 'gen-2'
        self.refused('chain_state')
        self.state.state['deployment_generation'] = 'gen-1'
        self.state.state['revision'] = 'c' * 40
        self.refused('chain_state')

    def test_teardown_needs_a_planned_attempt_and_planning_needs_the_previous_one_ended(self):
        self.state.state['stages']['teardown'] = []
        self.refused('plan_required')
        self.state.state['stages']['teardown'] = [['planned', 'authorized', 'applying']]
        self.refused('attempt_in_progress', action='plan')

    def test_the_cleanup_count_is_capped(self):
        self.refused('limit', prior_cleanups=['cleanup-1', 'cleanup-2', CLEANUP])

    # --- the plan, the inventory and the owner are re-derived from authoritative sources ---------------------------------
    def test_the_gate_derives_plan_facts_and_ownership_itself_from_the_saved_plan_and_the_live_inventory(self):
        result = self.authorize()
        self.assertEqual((self.sources.plan_reads, self.sources.inventory_reads), (2, 2))   # read, then re-read before the claim
        evidence = result['evidence']
        self.assertEqual(set(evidence), {'facts', 'inventory', 'approval', 'approval_version', 'ownership_version', 'state_etag'})
        self.assertEqual((evidence['approval_version'], evidence['ownership_version']), ('v1', 'own-v1'))

    def test_a_plan_that_destroys_anything_the_environment_does_not_own_is_refused_before_any_claim(self):
        base = fx.machines_changes(self.config, self.env)
        shared = fx.shared_tags(self.config)
        cases = {
            'a create': lambda c: c[0]['change'].update(actions=['create']),
            'a replace': lambda c: c[0]['change'].update(actions=['delete', 'create']),
            'the shared VPN host': lambda c: c[0]['change']['before'].update(tags_all=shared),
            'a shared volume': lambda c: c[1]['change']['before'].update(tags_all=shared),
            'an attachment to a foreign instance': lambda c: c[2]['change']['before'].update(instance_id='i-0wireguard'),
            'another environment key pair': lambda c: c[3]['change']['before'].update(id=ke.foundation_key_name('sandboxkit'), key_name=ke.foundation_key_name('sandboxkit')),
            'a security group the environment lacks': lambda c: c[4]['change']['before'].update(id='sg-0other'),
            'a DNS record in a shared name': lambda c: c[5]['change']['before'].update(name='vpn.shared.example.org'),
            'a DNS record in another zone': lambda c: c[5]['change']['before'].update(zone_id='Z0OTHER'),
            'an IAM role': lambda c: c.append(fx.change('aws_iam_role.x', 'aws_iam_role', {'id': 'r', 'tags_all': fx.contract_tags(self.config, self.env)})),
        }
        for name, mutate in cases.items():
            changes = copy.deepcopy(base)
            mutate(changes)
            self.set_plan(changes)
            self.claims = Claims()
            with self.subTest(name):
                self.refused('plan_scope')
                self.assertEqual((self.claims.claimed, self.state.transitions), ([], []))

    def test_an_owned_looking_plan_over_resources_that_are_shared_or_missing_live_is_refused(self):
        self.sources.aws_kw = {'retag': {'i-0control': fx.shared_tags(self.config)}}
        self.refused('plan_scope')
        self.sources.aws_kw = {'drop': ('vol-0data',)}
        self.refused('plan_scope')
        self.assertEqual(self.claims.claimed, [])

    def test_a_stale_inventory_is_refused(self):
        self.refused('inventory', now=self.later + dt.timedelta(hours=1), review_issued_at=self.review_at)

    # --- the digests bind the exact saved plan ----------------------------------------------------------------------
    def test_a_saved_plan_swapped_after_the_approval_is_refused(self):
        other = fx.plan_bytes(fx.machines_changes(self.config, self.env)[:2])
        self.sources.plan = other                                              # same review, different plan JSON
        self.refused('plan_evidence')
        review_for_other = fx.review_bytes(other, PLAN, self.actions['sha'])
        self.sources.review, self.sources.plan = review_for_other, other      # a consistent but unapproved review
        self.refused('plan_evidence')
        self.assertEqual(self.claims.claimed, [])

    def test_a_review_for_another_saved_plan_or_commit_is_refused(self):
        self.sources.review = fx.review_bytes(self.plan_bytes, 'e' * 64, self.actions['sha'])
        self.refused('plan_evidence')
        self.sources.review = fx.review_bytes(self.plan_bytes, PLAN, 'a' * 40)
        self.refused('plan_evidence')

    # --- races: the picture changes between the check and the claim --------------------------------------------------
    def test_a_resource_that_turns_up_or_changes_owner_between_the_two_reads_is_a_race(self):
        self.sources.after_first_inventory = lambda: self.sources.aws_kw.update(retag={'sg-0foundation': fx.shared_tags(self.config)})
        self.refused('race')                                                    # the re-read now sees it shared: refused, not claimed
        self.assertEqual((self.claims.claimed, self.state.transitions), ([], []))

    def test_an_extra_environment_resource_appearing_between_the_reads_is_a_race(self):
        extra = ('i-0new', fx.contract_tags(self.config, self.env))
        self.sources.after_first_inventory = lambda: self.sources.aws_kw.update(extra_instances=[extra])
        self.refused('race')
        self.assertEqual(self.claims.claimed, [])

    def test_the_owner_changing_between_the_reads_is_a_race(self):
        self.owner = Owner(versions=('own-v1', 'own-v2'))
        self.refused('race')
        self.assertEqual((self.claims.claimed, self.state.transitions), ([], []))

    def test_the_approval_being_replaced_between_the_reads_is_a_race(self):
        self.approvals.change_after = 1
        self.refused('race')
        self.assertEqual(self.claims.claimed, [])

    def test_the_chain_state_changing_between_the_reads_is_a_race(self):
        etags = iter(['"a"', '"b"'])
        self.state.read = lambda: (self.state.state, next(etags), 'ver')
        self.refused('race')
        self.assertEqual(self.claims.claimed, [])

    def test_a_live_run_appearing_between_the_reads_is_a_race(self):
        self.live = [[], ['99999']]
        self.refused('race')
        self.assertEqual(self.claims.claimed, [])

    def test_the_saved_plan_changing_between_the_reads_is_a_race_or_a_refusal_never_a_claim(self):
        calls = []
        original = self.sources.saved_plan

        def flipping(review_sha, plan_sha):
            calls.append(1)
            if len(calls) == 2:
                return self.sources.review, fx.plan_bytes(fx.machines_changes(self.config, self.env)[:1])
            return original(review_sha, plan_sha)
        self.sources.saved_plan = flipping
        self.refused('race')
        self.assertEqual(self.claims.claimed, [])

    # --- the interval between the final reads, the claim, the transition and execution ---------------------------------
    def conditional(self):
        self.state = ConditionalState(copy.deepcopy(APPLIED), self.env)
        self.claims = SingleUseClaims()
        return self.state

    def test_a_conditional_transition_failure_after_the_claim_never_returns_a_result_and_frees_a_retry_without_replaying_the_claim(self):
        state = self.conditional()
        state.fail = 'error'                                                    # the planned -> authorized write fails
        with self.assertRaises(cc.CleanupRefused) as caught:
            self.authorize()
        self.assertEqual((str(caught.exception), caught.exception.settled), ('transition_after_claim', 'failed'))
        self.assertEqual(len(self.claims.claimed), 1)                           # consumed
        self.assertEqual(state.state['stages']['teardown'], [['planned', 'failed']])
        # The same claim is never replayed: a new attempt needs a new plan (attempt 2) and claims under its own key.
        self.assertEqual(self.authorize(action='plan', review_sha256=None, plan_sha256=None, review_issued_at=None)['attempt'], 2)
        state.state['stages']['teardown'].append(['planned'])
        state.state['sequence'] += 1
        state.etag += 1
        self.assertTrue(self.authorize()['claimed'])
        self.assertEqual(len(self.claims.claimed), 2)

    def test_another_writer_winning_the_state_between_the_read_and_the_transition_loses_us_the_attempt_but_not_safety(self):
        state = self.conditional()
        self.claims.on_claim = lambda: state.transition('"e%d"' % state.etag, chain_id='chain-1', deployment_generation='gen-1',
                                                        revision=SHA, stage='teardown', attempt=1, status='authorized')   # the winner
        with self.assertRaises(cc.CleanupRefused) as caught:
            self.authorize()
        self.assertEqual((str(caught.exception), caught.exception.settled), ('transition_after_claim', 'left_authorized'))
        self.assertEqual(state.state['stages']['teardown'], [['planned', 'authorized']])     # the winner's attempt is untouched
        self.assertEqual(state.writes, [('teardown', 1, 'authorized')])                       # we wrote nothing

    def test_a_write_that_landed_but_lost_its_reply_is_left_for_a_reviewed_settle_and_cannot_be_replayed(self):
        state = self.conditional()
        state.fail = 'lost_reply'
        with self.assertRaises(cc.CleanupRefused) as caught:
            self.authorize()
        self.assertEqual((str(caught.exception), caught.exception.settled), ('transition_after_claim', 'left_authorized'))
        self.assertEqual(state.state['stages']['teardown'], [['planned', 'authorized']])
        self.refused('plan_required')                                           # replay: the attempt is no longer planned, and the claim is spent

    def test_a_conflict_on_the_settling_write_is_left_alone(self):
        state = self.conditional()
        state.fail = 'error'
        original = state.transition

        def racing(expected, **kw):
            if kw['status'] == 'failed':
                raise chain_state_store.ConflictError('another writer')
            return original(expected, **kw)
        state.transition = racing
        with self.assertRaises(cc.CleanupRefused) as caught:
            self.authorize()
        self.assertEqual(caught.exception.settled, 'left_planned')
        self.assertEqual(state.state['stages']['teardown'], [['planned']])

    def authorized(self):
        state = self.conditional()
        result = self.authorize()
        self.assertEqual(state.state['stages']['teardown'], [['planned', 'authorized']])
        self.assertEqual(state.state['sequence'], result['sequence_after'])
        return state, result

    def confirm(self, result, **over):
        args = dict(environment=self.env, cleanup_id=CLEANUP, record=self.record, review_sha256=self.review_sha, plan_sha256=PLAN,
                    now=self.later, config=self.config, state_factory=lambda: self.state, ownership=self.owner, live_runs=lambda: [],
                    sources=self.sources)
        args.update(over)
        return cc.confirm_before_apply(result, **args)

    def confirm_refused(self, result, phase, **over):
        before = self.state.writes.count(('teardown', 1, 'applying'))
        with self.assertRaises(cc.CleanupRefused) as caught:
            self.confirm(result, **over)
        self.assertEqual(str(caught.exception), phase)
        self.assertEqual(self.state.writes.count(('teardown', 1, 'applying')), before)       # a refusal never starts the apply

    def test_the_executor_confirms_then_moves_authorized_to_applying_once_and_a_replay_is_refused(self):
        state, result = self.authorized()
        self.owner = Owner(versions=('own-v1',))
        self.assertEqual(self.confirm(result)['status'], 'applying')
        self.assertEqual(state.state['stages']['teardown'], [['planned', 'authorized', 'applying']])
        self.confirm_refused(result, 'confirm_state')

    def test_a_change_after_the_final_read_is_missed_by_the_gate_but_stopped_by_the_executor_before_applying(self):
        # The gate cannot see what changes after its last read; this is the interval rereading does not close.
        state = self.conditional()
        self.claims.on_claim = lambda: self.sources.aws_kw.update(extra_instances=[('i-0new', fx.contract_tags(self.config, self.env))])
        result = self.authorize()                                               # succeeds: the change came after the last read
        self.assertTrue(result['claimed'])
        self.confirm_refused(result, 'confirm_evidence')                       # the executor sees it and does not start
        self.assertEqual(state.state['stages']['teardown'], [['planned', 'authorized']])

    def test_the_executor_refuses_every_kind_of_drift_after_the_claim(self):
        cases = {
            'a resource re-tagged shared': ('confirm_evidence', lambda: self.sources.aws_kw.update(retag={'i-0control': fx.shared_tags(self.config)})),
            'a resource gone': ('confirm_evidence', lambda: self.sources.aws_kw.update(drop=('vol-0data',))),
            'the saved plan swapped': ('confirm_evidence', lambda: setattr(self.sources, 'plan', fx.plan_bytes(fx.machines_changes(self.config, self.env)[:2]))),
            'the owner changed': ('confirm_owner', lambda: setattr(self, 'owner', Owner(versions=('own-v2',)))),
            'the owner released': ('confirm_owner', lambda: setattr(self, 'owner', Owner(fail=True))),
            'a live run': ('confirm_live_runs', None),
            'another writer moved the state': ('confirm_state', lambda: self.state.transition(
                '"e%d"' % self.state.etag, chain_id='chain-1', deployment_generation='gen-1', revision=SHA, stage='teardown', attempt=1, status='expired')),
        }
        for name, (phase, change) in cases.items():
            with self.subTest(name):
                self.owner = Owner()
                state, result = self.authorized()
                self.owner = Owner()
                try:
                    if change:
                        change()
                    self.confirm_refused(result, phase, live_runs=(lambda: ['999']) if name == 'a live run' else (lambda: []), ownership=self.owner)
                finally:
                    self.set_plan(fx.machines_changes(self.config, self.env))

    def test_two_executors_cannot_both_start_the_conditional_write_arbitrates(self):
        state, result = self.authorized()
        self.owner = Owner(versions=('own-v1',))
        # Another executor reads the same state and starts first; ours then loses the conditional write.
        state.before_write = lambda: state.transition('"e%d"' % state.etag, chain_id='chain-1', deployment_generation='gen-1',
                                                      revision=SHA, stage='teardown', attempt=1, status='applying')
        with self.assertRaises(cc.CleanupRefused) as caught:
            self.confirm(result)
        self.assertEqual(str(caught.exception), 'confirm_transition')
        self.assertEqual(state.state['stages']['teardown'], [['planned', 'authorized', 'applying']])
        self.assertEqual(state.writes.count(('teardown', 1, 'applying')), 1)

    def test_two_cleanup_ids_claim_independently_but_only_one_wins_the_attempt(self):
        # Claims are single-use per authorization id, so a second cleanup id could claim the same attempt; the conditional
        # state transition, not the claim, decides which of them may proceed.
        state = self.conditional()
        self.claims.keys.add(('cleanup-888', self.env, 'gen-1', 'teardown', 'teardown', 1))     # a rival already claimed under its own id
        state.transition('"e%d"' % state.etag, chain_id='chain-1', deployment_generation='gen-1', revision=SHA,
                         stage='teardown', attempt=1, status='authorized')                      # and won the transition
        self.refused('plan_required')                                                           # we cannot even start: not planned any more

    # --- review, approval and the single-use claim ------------------------------------------------------------------
    def test_a_review_built_before_the_cleanup_or_older_than_forty_eight_hours_is_refused(self):
        self.refused('review', review_issued_at=cc.moment(self.record['issued_at']) - dt.timedelta(seconds=1))
        self.refused('review', review_sha256=None)
        self.refused('review', plan_sha256='nothex')

    def test_the_exact_review_and_plan_must_have_been_approved_after_the_review_by_the_actor(self):
        self.refused('approval', review_sha256='1' * 64)
        self.refused('approval', plan_sha256='2' * 64)
        for mutate in (lambda a: a.update(approved_by='other'), lambda a: a.update(approved_at=cc.stamp(self.review_at - dt.timedelta(seconds=1))),
                       lambda a: a.update(approved_at=cc.stamp(self.later + dt.timedelta(seconds=1))),
                       lambda a: a.update(cleanup_id='cleanup-1'), lambda a: a.update(extra=1)):
            approval = copy.deepcopy(self.approval)
            mutate(approval)
            self.refused('approval', approval_store=Reader(approval))

    def test_a_consumed_claim_is_refused_and_never_retried(self):
        from test_chain_gate import Claims as C
        self.claims = C(fail=True)
        self.refused('claim')
        self.assertEqual(self.state.transitions, [])


if __name__ == '__main__':
    unittest.main()

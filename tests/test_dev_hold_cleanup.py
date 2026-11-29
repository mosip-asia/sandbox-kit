"""The configurable development hold (2 to 7 days) and the cleanup that still works after the setup authorization expired.

REAL: chain_authorization_dispatch (lifetime), dev_continuation (hold, bind_cleanup, finish, authorize), chain_gate.authorize, chain_authorization.validate.
SIMULATED: the stores (the fakes of tests/test_chain_gate.py)."""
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
from test_chain_gate import Chain, Claims, Owner
from test_chain_gate_continuation import Bindings, CONFIG, ENV, FIX, NOW, PLAN, REVIEW, SETUP, Store, authorization

HOUR = dt.timedelta(hours=1)


def stamp(value):
    return value.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


class Lifetime(unittest.TestCase):
    def test_a_normal_run_keeps_72_hours_and_the_hold_days_variable_is_the_only_way_to_change_it(self):
        self.assertEqual(dispatch.authorization_lifetime({}), dt.timedelta(hours=72))
        self.assertIsNone(dispatch.hold_days({}))
        self.assertEqual(authorization('1', SETUP, NOW)['expires_at'], stamp(NOW + 72 * HOUR))

    def test_two_to_seven_days_are_accepted_and_the_authorization_covers_setup_hold_and_the_teardown_margin(self):
        for days in range(2, 8):
            self.assertEqual(dispatch.authorization_lifetime({'KIT_DEV_HOLD_DAYS': str(days), 'KIT_DEV_RECOVERY_LIMIT': '4'}), dt.timedelta(days=days) + dt.timedelta(hours=36))
        with mock.patch.dict('os.environ', {'KIT_DEV_HOLD_DAYS': '5', 'KIT_DEV_RECOVERY_LIMIT': '4'}):
            record = authorization('1', SETUP, NOW)
        self.assertEqual(record['expires_at'], stamp(NOW + 5 * 24 * HOUR + 36 * HOUR))

    def test_a_long_authorization_needs_the_development_setup_marker_not_only_the_variable(self):
        with self.assertRaises(ValueError):
            dispatch.authorization_lifetime({'KIT_DEV_HOLD_DAYS': '5'})
        self.assertEqual(dispatch.authorization_lifetime({'KIT_DEV_HOLD_DAYS': '5', 'KIT_DEV_RECOVERY_LIMIT': '4'}), dt.timedelta(days=5, hours=36))
        self.assertEqual(dispatch.hold_days({'KIT_DEV_HOLD_DAYS': '5'}), 5)          # the hold step only reads the number

    def test_other_values_are_refused_never_clamped(self):
        for bad in ('1', '0', '8', '10', '-2', '5.0', ' 5', 'five', '٥'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                dispatch.authorization_lifetime({'KIT_DEV_HOLD_DAYS': bad, 'KIT_DEV_RECOVERY_LIMIT': '4'})


class Hold(unittest.TestCase):
    def state(self):
        return {'environment': ENV, 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'revision': SETUP, 'sequence': 0,
                'stages': {s: [['planned', 'authorized', 'applying', 'applied']] for s in dc.PRESERVED}}

    def hold(self, auth, *days, now=NOW):
        outputs = {s: {'o': '%064x' % (i + 1)} for i, s in enumerate(dc.PRESERVED)}
        return dc.hold(self.state(), auth, outputs, '%064x' % 9, now, *days)

    def test_the_default_hold_is_unchanged_it_ends_24_hours_before_the_72_hour_authorization_does(self):
        auth = authorization('1', SETUP, NOW - 4 * HOUR)
        held = self.hold(auth)
        self.assertEqual((held['hold_days'], held['session_expires_at']), (2, stamp(NOW + 44 * HOUR)))      # as before: the 72 hour authorization minus the 24 hour margin
        self.assertEqual(held['authorization_expires_at'], auth['expires_at'])

    def test_five_days_hold_for_five_full_days_with_a_day_left_for_the_teardown(self):
        with mock.patch.dict('os.environ', {'KIT_DEV_HOLD_DAYS': '5', 'KIT_DEV_RECOVERY_LIMIT': '4'}):
            auth = authorization('1', SETUP, NOW - 4 * HOUR)       # setup took four hours
        held = self.hold(auth, 5)
        self.assertEqual(held['session_expires_at'], stamp(NOW + 5 * 24 * HOUR))
        remaining = dc._parse(held['authorization_expires_at']) - dc._parse(held['session_expires_at'])
        self.assertGreaterEqual(remaining, dc.CLEANUP_MARGIN)
        self.assertEqual(held['hold_days'], 5)

    def test_a_longer_hold_than_the_authorization_covers_is_clamped_to_leave_the_teardown_margin(self):
        auth = authorization('1', SETUP, NOW - 4 * HOUR)             # 72 hour authorization, 68 hours left
        held = self.hold(auth, 5)
        self.assertEqual(dc._parse(held['authorization_expires_at']) - dc._parse(held['session_expires_at']), dc.CLEANUP_MARGIN)

    def test_days_outside_two_to_seven_and_non_integers_are_refused(self):
        auth = authorization('1', SETUP, NOW - 4 * HOUR)
        for bad in (1, 0, 8, True, '5', 5.0, None):
            with self.subTest(bad=bad), self.assertRaises(dc.ContinuationRefused) as caught:
                self.hold(auth, bad)
            self.assertEqual(caught.exception.code, 'bad_hold_days')


LATE = NOW + 100 * HOUR            # the setup authorization (72 hours from NOW - 5 h) has expired
RUN = '7'


class CleanupCase(unittest.TestCase):
    def setUp(self):
        Chain.transitions, Chain.stages = [], {}
        self.setup_auth = authorization('1', SETUP, NOW - 5 * HOUR)
        self.cleanup_auth = authorization(RUN, FIX, LATE - HOUR)
        self.held = {'schema': 1, 'environment': ENV, 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'setup_revision': SETUP, 'actor': 'operator',
                     'held_at': stamp(NOW - 4 * HOUR), 'session_expires_at': stamp(NOW + 44 * HOUR), 'hold_days': 2,
                     'authorization_expires_at': self.setup_auth['expires_at'], 'preserved': {}, 'preserved_inputs_sha256': '%064x' % 9, 'deadline': {}}
        self.owner = {'schema': 1, 'environment': ENV, 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'revision': SETUP, 'authorization_id': 'chain-1'}
        self.state = {'environment': ENV, 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'revision': SETUP, 'sequence': 3,
                      'stages': {s: [['planned', 'authorized', 'applying', 'applied']] for s in dc.PRESERVED}}
        self.actions = {'repository': CONFIG['github']['repository'], 'ref': 'refs/heads/' + CONFIG['github']['branch'], 'sha': FIX,
                        'actor': 'operator', 'triggering_actor': 'operator'}
        self.liveness = {'runs': [{'id': RUN, 'status': 'in_progress'}], 'setup_run': {'id': '1', 'status': 'completed'}, 'guard_present': False,
                         'observed_at': stamp(LATE)}

    def bind(self, **over):
        args = dict(held=self.held, now=LATE, authorization=self.cleanup_auth, run_id=RUN, actions=self.actions, state=self.state, ownership=self.owner,
                    liveness=self.liveness)
        args.update(over)
        return dc.bind_cleanup(**args)

    def refused(self, code, **over):
        with self.assertRaises(dc.ContinuationRefused) as caught:
            self.bind(**over)
        self.assertEqual(caught.exception.code, code)


class FinishPath(CleanupCase):
    def test_before_expiry_the_finish_applies_after_expiry_the_cleanup_workflow_does(self):
        self.assertEqual(dc.finish(self.held, now=NOW, ownership=self.owner, state=self.state), {'path': 'reviewed_teardown', 'available': True})
        self.assertEqual(dc.finish(self.held, now=LATE, ownership=self.owner, state=self.state), {'path': 'fresh_cleanup_authorization', 'available': True})

    def test_released_foreign_or_already_torn_down_chains_have_no_path_at_any_time(self):
        for now in (NOW, LATE):
            self.assertRaises(dc.ContinuationRefused, dc.finish, self.held, now=now, ownership=dict(self.owner, status='released'), state=self.state)
            self.assertRaises(dc.ContinuationRefused, dc.finish, self.held, now=now, ownership=dict(self.owner, chain_id='chain-9'), state=self.state)
            done = copy.deepcopy(self.state)
            done['stages']['teardown'] = [['planned', 'authorized', 'applying', 'applied', 'verified']]
            self.assertRaises(dc.ContinuationRefused, dc.finish, self.held, now=now, ownership=self.owner, state=done)


class Binding(CleanupCase):
    def test_a_fresh_authorization_binds_to_the_held_chain_for_teardown_only_after_the_setup_authorization_expired(self):
        binding = self.bind()
        self.assertEqual((binding['mode'], binding['chain_id'], binding['authorization_id'], binding['commit']), ('cleanup', 'chain-1', 'chain-' + RUN, FIX))
        self.assertEqual(binding['session_expires_at'], self.cleanup_auth['expires_at'])        # the session deadline does not apply; its own expiry does
        self.assertTrue(dc._parse(self.held['session_expires_at']) < LATE and dc._parse(self.held['authorization_expires_at']) < LATE)

    def test_a_guard_left_by_a_dead_run_refuses_early_because_the_teardown_apply_only_reconciles_its_own_runs_guard(self):
        self.refused('guard_held', liveness=dict(self.liveness, guard_present=True))
        self.assertEqual(self.bind(liveness=dict(self.liveness, guard_present=False))['mode'], 'cleanup')

    def test_the_binding_itself_refuses_while_the_setup_authorization_is_still_valid(self):
        # the workflow's check job also stops this; the binding must not depend on it
        self.refused('setup_authorization_not_expired', now=dc._parse(self.held['authorization_expires_at']) - dt.timedelta(minutes=1),
                     authorization=authorization(RUN, FIX, dc._parse(self.held['authorization_expires_at']) - HOUR))

    def test_every_other_binding_condition_still_refuses(self):
        self.refused('bad_hold', held=dict(self.held, schema=2))
        self.refused('state_differs_from_hold', state=dict(self.state, deployment_generation='gen-2'))
        self.refused('state_differs_from_hold', state=dict(self.state, revision='c' * 40))
        self.refused('state_differs_from_hold', state=dict(self.state, chain_id='chain-3'))
        self.refused('not_held', ownership=None)
        self.refused('not_held', ownership=dict(self.owner, status='released'))
        self.refused('live_owner_differs', ownership=dict(self.owner, chain_id='chain-9'))
        self.refused('live_owner_differs', ownership=dict(self.owner, deployment_generation='gen-2'))
        done = copy.deepcopy(self.state)
        done['stages']['teardown'] = [['planned', 'authorized', 'applying', 'applied', 'verified']]
        self.refused('already_torn_down', state=done)
        self.refused('authorization_not_for_this_run', run_id='8')
        self.refused('authorization_not_for_this_run', run_id='x')
        self.refused('authorization_not_fresh', authorization=self.setup_auth, run_id='1', liveness=dict(self.liveness, runs=[{'id': '1', 'status': 'in_progress'}]))
        self.refused('authorization_not_for_this_commit_and_actor', actions=dict(self.actions, sha='d' * 40))
        self.refused('authorization_not_for_this_commit_and_actor', actions=dict(self.actions, actor='someone'))
        self.refused('authorization_not_for_this_commit_and_actor', actions=dict(self.actions, triggering_actor='someone'))
        self.refused('authorization_not_for_this_commit_and_actor', held=dict(self.held, actor='someone'))
        later = LATE + 5 * 24 * HOUR
        self.refused('authorization_expired', now=later, liveness=dict(self.liveness, observed_at=stamp(later)))
        stale = authorization(RUN, FIX, LATE - 7 * HOUR)
        self.refused('authorization_expired', authorization=stale)               # issued more than six hours before this run's bind

    def test_another_live_run_or_an_unproven_listing_refuses(self):
        self.refused('another_run_live', liveness=dict(self.liveness, runs=self.liveness['runs'] + [{'id': '99', 'status': 'in_progress'}]))
        self.refused('liveness_unproven', liveness=dict(self.liveness, runs=[]))
        self.refused('liveness_unproven', liveness=dict(self.liveness, observed_at=stamp(LATE - HOUR)))
        self.refused('setup_run_live', liveness=dict(self.liveness, setup_run={'id': '1', 'status': 'in_progress'}))

    def test_the_continue_binding_is_unchanged_it_still_needs_an_unexpired_session_and_a_released_guard(self):
        self.assertRaises(dc.ContinuationRefused, dc.bind, self.held, now=LATE, authorization=self.cleanup_auth, run_id=RUN, actions=self.actions, state=self.state,
                          ownership=self.owner, outputs_now={}, preserved_inputs_now='%064x' % 9, liveness=self.liveness)


class Gate(CleanupCase):
    def cleanup_gate(self, stage='teardown', action='plan', now=LATE, binding=None, claims=None, **kw):
        record = binding or self.bind()
        return chain_gate.authorize(ENV, 'chain-1', stage, action, actions=self.actions, now=now, config=CONFIG,
                                    store=Store(self.setup_auth, self.cleanup_auth), state_factory=Chain, ownership=Owner(), claims=claims or Claims(),
                                    continuation={'authorization_id': 'chain-' + RUN, 'binding_store': Bindings(record)}, **kw)

    def refused(self, label, call):
        with self.assertRaises(chain_gate.GateRefused) as caught:
            call()
        self.assertEqual(str(caught.exception), label)

    def test_the_setup_authorization_alone_is_refused_for_teardown_after_it_expired_which_is_why_the_cleanup_exists(self):
        self.refused('scope', lambda: chain_gate.authorize(ENV, 'chain-1', 'teardown', 'plan', actions=dict(self.actions, sha=SETUP), now=LATE, config=CONFIG,
                                                           store=Store(self.setup_auth), state_factory=Chain, ownership=Owner(), claims=Claims()))

    def test_the_cleanup_binding_plans_and_then_claims_a_teardown_once_under_its_own_authorization_after_the_setup_authorization_expired(self):
        Chain.stages = {s: [['planned', 'authorized', 'applying', 'applied']] for s in dc.PRESERVED}
        self.assertEqual(self.cleanup_gate()['attempt'], 1)
        Chain.stages['teardown'] = [['planned']]
        claims = Claims()
        result = self.cleanup_gate(action='teardown', claims=claims, review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=LATE)
        self.assertEqual((result['claimed'], claims.claimed[0]['authorization_id'], claims.claimed[0]['commit'], claims.claimed[0]['stage']), (True, 'chain-' + RUN, FIX, 'teardown'))
        self.assertTrue(dc._parse(claims.claimed[0]['expires_at']) <= dc._parse(self.cleanup_auth['expires_at']))

    def test_a_cleanup_binding_can_never_run_anything_but_the_teardown(self):
        for stage in ('platform', 'mosip', 'pause', 'resume', 'vpn-journey', 'capacity', 'hosts', 'observation', 'rancher', 'audit'):
            self.refused('continuation_stage_not_continuable', lambda s=stage: self.cleanup_gate(stage=s))

    def test_a_cleanup_binding_runs_only_the_teardowns_plan_and_apply_never_delete_data(self):
        for action in ('delete-data', 'deploy', 'recover', 'verify', 'inspect', 'destroy'):
            self.refused('continuation_stage_not_continuable', lambda a=action: self.cleanup_gate(stage='teardown', action=a))

    def test_a_continue_binding_still_cannot_run_the_teardown(self):
        continue_binding = dict(self.bind(), mode=None)
        del continue_binding['mode']
        continue_binding['session_expires_at'] = stamp(LATE + 10 * HOUR)
        self.refused('continuation_stage_not_continuable', lambda: self.cleanup_gate(binding=continue_binding))

    def test_the_cleanup_binding_ends_with_its_authorization_and_a_stale_review_is_refused(self):
        Chain.stages = {'teardown': [['planned']]}
        end = dc._parse(self.cleanup_auth['expires_at'])
        self.refused('continuation_session_expired', lambda: self.cleanup_gate(action='teardown', now=end, review_sha256=REVIEW, plan_sha256=PLAN, review_issued_at=LATE))
        self.refused('continuation_review_stale', lambda: self.cleanup_gate(action='teardown', now=LATE + 49 * HOUR, review_sha256=REVIEW, plan_sha256=PLAN,
                                                                           review_issued_at=LATE))

    def test_a_binding_of_another_chain_or_commit_is_refused(self):
        self.refused('continuation_binding_not_for_this_chain', lambda: self.cleanup_gate(binding=dict(self.bind(), chain_id='chain-9')))
        self.refused('continuation_authorization_not_for_this_commit_and_actor', lambda: self.cleanup_gate(binding=dict(self.bind(), commit='d' * 40)))
        self.refused('continuation_state_differs_from_binding', lambda: self.cleanup_gate(binding=dict(self.bind(), deployment_generation='gen-2')))

    def test_a_previous_teardown_attempt_in_progress_blocks_a_new_plan_like_the_normal_gate(self):
        Chain.stages = {'teardown': [['planned', 'authorized', 'applying']]}
        self.refused('continuation_attempt_in_progress', lambda: self.cleanup_gate())


@unittest.skipUnless((KIT / '.github/workflows/sandbox-kit-orchestrator-dev-0-to-n.yml').is_file(), 'private workflow not shipped')
class Workflows(unittest.TestCase):
    """The generated workflows: the hold input, the two mutually exclusive end paths, and what the cleanup can and cannot run."""
    @classmethod
    def setUpClass(cls):
        import dev_workflow_build as build
        cls.build = build
        cls.text = {name: (KIT / '.github/workflows' / name).read_text() for name in (build.SETUP, build.FINISH, build.CLEANUP, build.CONTINUE)}

    def jobs(self, name):
        return self.build.split_jobs(self.text[name])

    def test_every_generated_workflow_is_current(self):
        self.assertEqual(self.build.main(['--check']), 0)

    def test_the_setup_offers_two_to_seven_days_defaulting_to_two_and_passes_them_to_the_authorization_and_the_hold(self):
        text = self.text[self.build.SETUP]
        self.assertIn("      hold_days:", text)
        block = text[text.index('      hold_days:'):text.index('permissions:')]
        self.assertIn("default: '2'", block)
        self.assertEqual([line.strip() for line in block.splitlines() if line.strip().startswith("- '")], ["- '%d'" % d for d in range(2, 8)])
        jobs = self.jobs(self.build.SETUP)
        for name in ('authorize_start', 'dev_hold'):
            self.assertIn('KIT_DEV_HOLD_DAYS: ${{ inputs.hold_days }}', jobs[name], name)
        for name, block in jobs.items():
            if name not in ('authorize_start', 'dev_hold'):
                self.assertNotIn('KIT_DEV_HOLD_DAYS', block, name)
        self.assertNotIn('KIT_DEV_HOLD_DAYS', (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text())     # the normal chain can never ask for a longer hold

    def test_the_finish_and_the_cleanup_each_refuse_the_other_ones_case(self):
        self.assertIn('--expect-path reviewed_teardown', self.jobs(self.build.FINISH)['check'])
        self.assertIn('--expect-path fresh_cleanup_authorization', self.jobs(self.build.CLEANUP)['check'])
        self.assertNotIn('continuation_authorization_id', self.text[self.build.FINISH])

    def test_the_cleanup_runs_only_the_teardown_inventory_and_release_under_the_bound_fresh_authorization(self):
        jobs = self.jobs(self.build.CLEANUP)
        self.assertEqual(list(jobs), ['check', 'authorize', 'teardown_review', 'teardown_plan', 'teardown_apply', 'inventory', 'abandon'])
        self.assertIn('dev_path.py bind-cleanup', jobs['authorize'])
        self.assertNotIn('dev_path.py bind ', jobs['authorize'])
        for name in ('teardown_review', 'teardown_plan', 'teardown_apply'):
            self.assertIn('continuation_authorization_id: ${{ needs.authorize.outputs.authorization_id }}', jobs[name], name)
        self.assertIn('continuation_authorization_id: ${{ needs.authorize.outputs.authorization_id }}', jobs['teardown_review'])    # the review's gate reads the authorization too
        for name in ('check', 'inventory', 'abandon'):
            self.assertNotIn('continuation_authorization_id', jobs[name], name)
        for name, block in jobs.items():
            self.assertNotIn('platform_', block.replace('platform_attempt', ''), name)
            for forbidden in ('cluster-apply', 'cluster-plan', 'cluster-review', 'small-vpn-journey', 'capacity-apply.yml\n    with:\n      environment: ${{ inputs.environment }}\n      chain_id: ${{ inputs.chain_id }}\n      continuation_authorization_id: ${{ needs.authorize.outputs.authorization_id }}\n      bundle_sha256: ${{ needs.check'):
                self.assertNotIn(forbidden, block, name)
        # every teardown job waits for the binding, so nothing runs without it
        for name in ('teardown_review', 'teardown_plan', 'teardown_apply', 'inventory', 'abandon'):
            self.assertIn('authorize', self.build.needs_of(jobs[name]), name)
        self.assertIn("KIT_DEV_RECOVERY_LIMIT: '15'", jobs['authorize'])

    def test_the_cleanup_never_starts_by_itself_and_shares_the_environments_concurrency_group(self):
        text = self.text[self.build.CLEANUP]
        self.assertIn('workflow_dispatch', text)
        for trigger in ('schedule:', 'push:', 'pull_request', 'workflow_run', 'repository_dispatch'):
            self.assertNotIn(trigger, text)
        self.assertEqual(text.count('group: sandbox-kit-dev-${{ github.repository }}-${{ inputs.environment }}'), 1)
        self.assertEqual(self.text[self.build.FINISH].count('group: sandbox-kit-dev-${{ github.repository }}-${{ inputs.environment }}'), 1)


class FinishCheckCommand(unittest.TestCase):
    """dev_path finish-check with --expect-path, against fake stores and a real clock."""
    def run_check(self, expired, expect):
        import dev_path
        import chain_ownership
        import chain_state_store
        import io
        now = dt.datetime.now(dt.timezone.utc)
        expires = now - 2 * HOUR if expired else now + 2 * HOUR
        held = {'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'authorization_expires_at': stamp(expires)}
        owner = {'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'status': 'held'}
        state = {'chain_id': 'chain-1', 'stages': {}}

        class Dev:
            read_hold = staticmethod(lambda chain: held)

        class Chain:
            def __init__(self, *a, **k): pass
            def read(self): return state, 'etag', 'v'

        class Owner:
            def __init__(self, *a, **k): pass
            def read(self): return owner, 'v', 'd'

        store = mock.Mock(client=object(), bucket='b', account_id='123456789012', kms_key_arn='arn', storage_protection_verifier=lambda: True)
        with mock.patch.object(dev_path, '_context', return_value=({}, store, Dev, None, [''])), mock.patch.object(chain_state_store, 'ChainStateStore', Chain), \
                mock.patch.object(chain_ownership, 'ChainOwnership', Owner), mock.patch('sys.stdout', io.StringIO()), mock.patch('sys.stderr', io.StringIO()) as err:
            try:
                dev_path.main(['finish-check', '--environment', 'sandboxkit', '--chain-id', 'chain-1', '--expect-path', expect])
                return 0, ''
            except SystemExit as stop:
                return stop.code, err.getvalue()

    def test_the_right_workflow_passes_and_the_wrong_one_is_told_which_to_use(self):
        self.assertEqual(self.run_check(False, 'reviewed_teardown')[0], 0)
        self.assertEqual(self.run_check(True, 'fresh_cleanup_authorization')[0], 0)
        code, message = self.run_check(True, 'reviewed_teardown')
        self.assertEqual(code, 2)
        self.assertIn('dispatch the DEV cleanup workflow', message)
        code, message = self.run_check(False, 'fresh_cleanup_authorization')
        self.assertEqual(code, 2)
        self.assertIn('use the DEV finish workflow', message)


if __name__ == '__main__':
    unittest.main()

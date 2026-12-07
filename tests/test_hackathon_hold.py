"""Leaving a Hackathon (selection profile) deployment RUNNING for testing, then the existing reviewed teardown, inventory and release.

REAL: dev_continuation.hold_complete, bind*, finish, bind_cleanup; dev_path hold-complete and hold-summary; the generated Hackathon workflow and its tie to the orchestrator.
SIMULATED: the stores (the fakes of test_dev_hold_cleanup)."""
import copy
import datetime as dt
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import deployment_store
import dev_continuation as dc
import dev_workflow_build as build
from test_chain_gate_continuation import ENV, FIX, NOW, SETUP, authorization
from test_dev_hold_cleanup import CleanupCase, HOUR, LATE, RUN, stamp

DONE = [['planned', 'authorized', 'applying', 'applied']]


def complete_state():
    stages = {s: copy.deepcopy(DONE) for s in dc.COMPLETE_STAGES}
    stages['mosip'] = [['planned', 'authorized', 'applying', 'applied', 'verified']]
    stages['resume'] = [['planned', 'authorized', 'applying', 'applied', 'verified']]
    return {'environment': ENV, 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'revision': SETUP, 'sequence': 0, 'stages': stages}


class CompleteHold(unittest.TestCase):
    def hold(self, state=None, auth=None, days=2, digest='%064x' % 9, now=NOW):
        return dc.hold_complete(state or complete_state(), auth or authorization('1', SETUP, NOW - 4 * HOUR), digest, now, days)

    def test_a_deployment_that_applied_every_stage_is_held_as_final_and_records_what_applied(self):
        held = self.hold()
        self.assertEqual((held['schema'], held['kind'], held['hold_days'], held['chain_id']), (1, 'complete', 2, 'chain-1'))
        self.assertEqual(set(held['applied']), set(dc.COMPLETE_STAGES))
        self.assertEqual(held['applied']['mosip'], {'attempt': 1, 'status': 'verified'})
        self.assertEqual(held['deadline']['enforced_automatically'], False)
        self.assertNotIn('preserved', held)

    def test_every_stage_must_have_applied_and_nothing_may_have_started_the_teardown(self):
        for stage in dc.COMPLETE_STAGES:
            missing = complete_state()
            del missing['stages'][stage]
            failed = complete_state()
            failed['stages'][stage] = [['planned', 'authorized', 'applying', 'failed']]
            for label, state in (('missing', missing), ('failed', failed)):
                with self.subTest(stage=stage, case=label), self.assertRaises(dc.ContinuationRefused) as caught:
                    self.hold(state)
                self.assertEqual(caught.exception.code, 'earlier_stage_not_applied')
        torn = complete_state()
        torn['stages']['teardown'] = [['planned']]
        with self.assertRaises(dc.ContinuationRefused) as caught:
            self.hold(torn)
        self.assertEqual(caught.exception.code, 'past_the_hold_point')

    def test_days_digest_and_authorization_are_checked_like_the_continuation_hold(self):
        for days in (1, 8, True, '5', None):
            with self.subTest(days=days), self.assertRaises(dc.ContinuationRefused) as caught:
                self.hold(days=days)
            self.assertEqual(caught.exception.code, 'bad_hold_days')
        for digest in ('x', None, 'A' * 64):
            with self.subTest(digest=digest), self.assertRaises(dc.ContinuationRefused) as caught:
                self.hold(digest=digest)
            self.assertEqual(caught.exception.code, 'bad_outputs')
        for auth in (authorization('2', SETUP, NOW), authorization('1', FIX, NOW)):
            with self.assertRaises(dc.ContinuationRefused) as caught:
                self.hold(auth=auth)
            self.assertEqual(caught.exception.code, 'authorization_not_the_chains')

    def test_the_session_never_extends_into_the_teardown_margin(self):
        held = self.hold(days=7)
        self.assertEqual(dc._parse(held['authorization_expires_at']) - dc._parse(held['session_expires_at']), dc.CLEANUP_MARGIN)


class FinalMeansFinal(CleanupCase):
    def setUp(self):
        super().setUp()
        self.held = dict(self.held, kind='complete')
        self.held.pop('preserved')
        self.state = complete_state()
        self.state['sequence'] = 3

    def test_nothing_can_be_continued_inspected_or_repaired_through_the_development_path(self):
        common = dict(now=NOW, authorization=self.cleanup_auth, run_id=RUN, actions=self.actions, state=self.state, ownership=self.owner, liveness=self.liveness)
        for call, extra in ((dc.bind, {'outputs_now': {}, 'preserved_inputs_now': '%064x' % 9}), (dc.bind_inspect, {}), (dc.bind_repair, {})):
            with self.subTest(call.__name__), self.assertRaises(dc.ContinuationRefused) as caught:
                call(self.held, **common, **extra)
            self.assertEqual(caught.exception.code, 'hold_is_final')

    def test_the_existing_finish_and_cleanup_serve_it_unchanged(self):
        self.assertEqual(dc.finish(self.held, now=NOW, ownership=self.owner, state=self.state), {'path': 'reviewed_teardown', 'available': True})
        self.assertEqual(dc.finish(self.held, now=LATE, ownership=self.owner, state=self.state), {'path': 'fresh_cleanup_authorization', 'available': True})
        binding = self.bind()
        self.assertEqual((binding['mode'], binding['chain_id']), ('cleanup', 'chain-1'))

    def test_the_cleanup_still_refuses_early_a_held_guard_a_released_owner_and_a_finished_teardown(self):
        self.refused('setup_authorization_not_expired', now=NOW)
        self.refused('not_held', ownership=dict(self.owner, status='released'))
        done = copy.deepcopy(self.state)
        done['stages']['teardown'] = [['planned', 'authorized', 'applying', 'applied', 'verified']]
        self.refused('already_torn_down', state=done)
        self.refused('guard_held', liveness=dict(self.liveness, guard_present=True))

    def refused(self, code, **over):
        with self.assertRaises(dc.ContinuationRefused) as caught:
            self.bind(**over)
        self.assertEqual(caught.exception.code, code)


class Command(unittest.TestCase):
    """`dev_path hold-complete` and `hold-summary` against fake stores."""
    def run_command(self, command, state, held=None):
        import chain_ownership
        import chain_state_store
        import dev_path
        written = []
        auth = authorization('1', SETUP, dt.datetime.now(dt.timezone.utc) - 2 * HOUR)
        state = dict(state, chain_id='chain-1', revision=SETUP, environment='hackathon-small')

        class Dev:
            @staticmethod
            def write_hold(record):
                written.append(record)
                return '%064x' % 5

            @staticmethod
            def read_hold(chain):
                return held or written[0]

        class Chain:
            def __init__(self, *a, **k): pass
            def read(self): return state, 'etag', 'v'

        class Owner:
            def __init__(self, *a, **k): pass
            def read(self): return None, 'v', 'd'

        store = mock.Mock(client=object(), bucket='b', account_id='123456789012', kms_key_arn='arn', storage_protection_verifier=lambda: True)
        store.read.return_value = (dict(auth, id='chain-1', commit=SETUP), 'v', None)
        out = io.StringIO()
        import kit_environments as ke
        with mock.patch.object(dev_path, '_context', return_value=(ke.load(), store, Dev, None, [''])), mock.patch.object(chain_state_store, 'ChainStateStore', Chain), \
                mock.patch.object(chain_ownership, 'ChainOwnership', Owner), mock.patch('sys.stdout', out), mock.patch('sys.stderr', io.StringIO()) as err:
            try:
                dev_path.main([command, '--environment', 'hackathon-small', '--chain-id', 'chain-1'])
                return 0, out.getvalue(), written, err.getvalue()
            except SystemExit as stop:
                return stop.code, out.getvalue(), written, err.getvalue()

    def test_hold_complete_writes_one_final_hold_and_the_summary_says_what_is_running_and_how_to_finish(self):
        code, out, written, err = self.run_command('hold-complete', complete_state())
        self.assertEqual(code, 0, err)
        self.assertEqual(len(written), 1)
        self.assertEqual(written[0]['kind'], 'complete')
        self.assertEqual(json.loads(out)['kind'], 'complete')
        code, summary, _, err = self.run_command('hold-summary', dict(complete_state(), stages=dict(complete_state()['stages'], **{'vpn-journey': [['planned', 'verified']]})), held=written[0])
        self.assertEqual(code, 0, err)
        import dev_path
        for needle in ('Selection-profile hold: chain-1', 'still RUNNING', 'this hold is final', dev_path.FINISH_WORKFLOW, dev_path.CLEANUP_WORKFLOW, 'Browser journey: attempt 1, verified', 'runtime_accepted'):
            self.assertIn(needle, summary)
        self.assertNotIn('Continue with', summary)

    def test_an_incomplete_deployment_is_refused_and_nothing_is_written(self):
        state = complete_state()
        del state['stages']['resume']
        code, _, written, err = self.run_command('hold-complete', state)
        self.assertEqual(code, 2)
        self.assertEqual(written, [])
        self.assertIn('earlier_stage_not_applied', err)


class FinishAndCleanupCommandsOnAFinalHold(unittest.TestCase):
    """The exact `dev_path` commands the DEV finish and DEV cleanup workflows run, against a final hold whose chain has no Observation or Rancher stage. `resolve` used to ask for
    both and fail with a KeyError, so a held selection environment had no working teardown path (found before the first finish)."""
    def records(self):
        import hashlib
        import dev_path
        proposed = {'stages': {'capacity': {'tfvars_sha256': 'a' * 64}}}
        raw = dev_path._review_bytes(proposed)
        def read_json(stage, action, attempt, name='output-evidence.json'):
            if (stage, action, name) == ('capacity', 'plan', 'plan-evidence.json'):
                return {'files': {'proposed-stage.json': {'sha256': hashlib.sha256(raw).hexdigest()}}}
            if (stage, action, name) == ('capacity', 'plan', 'proposed-stage.json'):
                return proposed
            return None
        return proposed, read_json

    def test_resolve_returns_capacity_and_hosts_attempts_for_a_final_hold_without_observation_or_rancher(self):
        import dev_path
        proposed, read_json = self.records()
        state = complete_state()
        self.assertNotIn('observation', state['stages'])
        self.assertNotIn('rancher', state['stages'])
        held = {'kind': 'complete'}
        with mock.patch.object(deployment_store, 'capacity_review_digest', return_value='b' * 64):
            found = dev_path.resolve(state, read_json, None, dev_path.resolve_stages(held))
        self.assertEqual(found['attempts'], {'capacity': 1, 'hosts': 1})
        self.assertEqual(found['bundle_sha256'], 'b' * 64)
        del state['stages']['hosts']
        with self.assertRaises(dev_path.DevPathError):
            dev_path.resolve(state, read_json, None, dev_path.resolve_stages(held))

    def test_a_continuation_hold_still_needs_every_preserved_stage(self):
        import dev_path
        _, read_json = self.records()
        self.assertEqual(dev_path.resolve_stages({}), dc.PRESERVED)
        with self.assertRaises(dev_path.DevPathError):
            dev_path.resolve(complete_state(), read_json, None, dev_path.resolve_stages({}))

    @unittest.skipUnless((KIT / '.github/workflows/sandbox-kit-orchestrator-hackathon-hold.yml').is_file(), 'private workflow not shipped')
    def test_the_read_commands_of_the_finish_and_cleanup_workflows_run_for_a_final_hold(self):
        """The commands are read from the workflows, so a new one has to be handled here. finish-check and resolve are run through `main`; bind-cleanup writes a binding and its
        judgement is covered by FinalMeansFinal (dc.bind_cleanup)."""
        import re as _re
        wf = KIT / '.github/workflows'
        commands = set()
        for name in (build.FINISH, build.CLEANUP):
            commands |= set(_re.findall(r'dev_path\.py ([a-z-]+)', (wf / name).read_text()))
        self.assertEqual(commands, {'finish-check', 'resolve', 'bind-cleanup'})
        import chain_ownership
        import chain_state_store
        import dev_path
        import kit_environments as ke
        proposed, read_json = self.records()
        state = dict(complete_state(), environment='hackathon-small')
        owner = {'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'status': 'held'}
        later = dt.datetime.now(dt.timezone.utc) + 2 * HOUR
        held = {'kind': 'complete', 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'authorization_expires_at': stamp(later)}

        class Dev:
            read_hold = staticmethod(lambda chain: held)

        class Chain:
            def __init__(self, *a, **k): pass
            def read(self): return state, 'etag', 'v'

        class Owner:
            def __init__(self, *a, **k): pass
            def read(self): return owner, 'v', 'd'

        class Collectors:
            def __init__(self, *a): pass
            capacity_review_retained = staticmethod(lambda digest: True)

        store = mock.Mock(client=object(), bucket='b', account_id='123456789012', kms_key_arn='arn', storage_protection_verifier=lambda: True)
        for command, extra in (('finish-check', ['--expect-path', 'reviewed_teardown']), ('resolve', [])):
            out = io.StringIO()
            with mock.patch.object(dev_path, '_context', return_value=(ke.load(), store, Dev, read_json, [''])), mock.patch.object(chain_state_store, 'ChainStateStore', Chain), \
                    mock.patch.object(chain_ownership, 'ChainOwnership', Owner), mock.patch.object(dev_path, '_Collectors', Collectors), \
                    mock.patch.object(deployment_store, 'capacity_review_digest', return_value='b' * 64), mock.patch('sys.stdout', out), mock.patch('sys.stderr', io.StringIO()) as err:
                dev_path.main([command, '--environment', 'hackathon-small', '--chain-id', 'chain-1'] + extra)
            self.assertTrue(out.getvalue(), command)


@unittest.skipUnless((KIT / '.github/workflows/sandbox-kit-orchestrator-hackathon-hold.yml').is_file(), 'private workflow not shipped')
class Workflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (KIT / '.github/workflows' / build.HACKATHON).read_text()
        cls.jobs = build.split_jobs(cls.text)
        cls.orchestrator = build.source_jobs()

    def test_it_is_generated_and_current(self):
        self.assertEqual(build.main(['--check']), 0)
        self.assertEqual(self.text, build.hackathon_workflow())

    def test_every_job_it_runs_is_the_orchestrators_own_block(self):
        for name, block in self.jobs.items():
            if name in ('hackathon_hold', 'authorize_start') or name in build.HACKATHON_SUSPENDED:
                continue
            original = self.orchestrator[name]
            body = lambda b: [l for l in b.splitlines() if not l.startswith(('    needs:', '    if:')) and l != '      hold_days: ${{ inputs.hold_days }}']   # the one added line: the hold reaches the preflight
            self.assertEqual(body(block), body(original), name)

    def test_it_runs_the_whole_deployment_and_none_of_the_other_operations(self):
        for name in ('capacity_apply', 'hosts_deploy', 'platform_apply', 'mosip_apply', 'mosip_apply_r4', 'mosip_final', 'verify', 'pause_apply', 'resume_apply', 'vpn_journey', 'routing_diag', 'hackathon_hold',
                     'teardown_review', 'teardown_apply', 'inventory', 'abandon'):
            self.assertIn(name, self.jobs)
        for name in self.jobs:
            self.assertFalse(name.startswith(('esignet_', 'drill_', 'resume_checkpoint', 'end_teardown', 'end_inventory', 'end_release')), name)
        for name in ('status', 'cancel', 'chain_evidence', 'resume_verify'):
            self.assertNotIn(name, self.jobs)
        self.assertNotIn("inputs.operation", self.text)

    def test_the_reference_only_jobs_skip_themselves_and_the_reference_profile_is_refused(self):
        for name in ('obs_review', 'ranch_review'):
            self.assertIn("needs.authorize_start.outputs.reference == 'true'", self.jobs[name])
        self.assertIn('Refuse the Selection-profile hold for the reference profile', self.jobs['authorize_start'])
        self.assertIn('!= true', self.jobs['authorize_start'])
        self.assertIn("KIT_DEV_HOLD_DAYS: ${{ inputs.hold_days }}", self.jobs['authorize_start'])
        self.assertIn("KIT_DEV_RECOVERY_LIMIT: '4'", self.jobs['authorize_start'])

    def test_the_hold_needs_verification_pause_and_resume_but_not_a_passing_journey(self):
        hold = self.jobs['hackathon_hold']
        self.assertIn("needs.verify.result == 'success' && needs.resume_apply.result == 'success'", hold)
        self.assertNotIn("vpn_journey.result == 'success'", hold)
        self.assertIn('hold-complete', hold)
        self.assertIn('hold-summary', hold)

    def test_only_a_recorded_hold_suspends_the_teardown_the_inventory_and_the_release(self):
        for name in build.HACKATHON_SUSPENDED:
            block = self.jobs[name]
            self.assertIn("needs.hackathon_hold.result != 'success'", block, name)
            self.assertIn('hackathon_hold', build.needs_of(block), name)
        for name in ('teardown_plan', 'teardown_apply'):
            self.assertNotIn('hackathon_hold', self.jobs[name])      # they follow the review, which is suspended

    def test_the_dispatch_offers_two_to_seven_days_and_no_other_operation(self):
        head = self.text.split('\njobs:\n', 1)[0]
        self.assertIn("default: '2'", head)
        for day in '234567':
            self.assertIn("- '%s'" % day, head)
        self.assertNotIn('operation:', head)
        self.assertNotIn('network', head)

    def test_it_shares_the_environments_concurrency_group_with_the_orchestrator(self):
        self.assertEqual(self.jobs['authorize_start'].count('group: sandbox-kit-orchestrator-${{ github.repository }}-${{ inputs.environment }}'), 1)


class HoldReachesThePreflightAndTheStart(unittest.TestCase):
    """Run 45744480044 died in the preflight: the stored authorization of a hold lives hold days plus 36 hours, and the preflight and the chain start re-derive it from the
    environment. They were never told the hold, so they expected 72 hours and refused the record. The dispatch's hold has to reach both."""
    NOW = dt.datetime(2026, 11, 26, 3, 0, tzinfo=dt.timezone.utc)

    def stored_and_actions(self, env_vars):
        import chain_authorization_dispatch as dispatch
        import kit_environments as ke
        config = ke.load()
        registered = ke.environment('hackathon-small', config)
        with mock.patch.dict('os.environ', env_vars, clear=False):
            auth = dispatch.build_authorization(
                environment='hackathon-small', lifecycle_scope='rehearsal-and-teardown', actor='operator', repository=config['github']['repository'], ref='refs/heads/main',
                commit='c' * 40, run_id='123456789', config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(), lock_digests=dispatch._lock_digests(KIT),
                profile=registered['profile'], capabilities=dispatch._capabilities('hackathon-small', config), now=self.NOW,
                public_applications=registered['public_applications'])
        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/main', 'sha': 'c' * 40, 'actor': 'operator', 'triggering_actor': 'operator'}
        return dispatch, config, auth, actions

    def validate(self, dispatch, config, auth, actions, env_vars):
        with mock.patch.dict('os.environ', env_vars, clear=False):
            return dispatch.validate_current_scope(auth, environment='hackathon-small', lifecycle_scope='rehearsal-and-teardown', actions=actions, run_id='123456789',
                                                   config=config, config_path=KIT / 'sandbox-kit.config.json', now=self.NOW)

    def test_the_failure_is_reproduced_and_the_hold_variables_are_what_cure_it(self):
        hold = {'KIT_DEV_HOLD_DAYS': '2', 'KIT_DEV_RECOVERY_LIMIT': '4'}
        dispatch, config, auth, actions = self.stored_and_actions(hold)
        clean = {'KIT_DEV_HOLD_DAYS': '', 'KIT_DEV_RECOVERY_LIMIT': ''}
        with self.assertRaises(ValueError):                         # what the preflight did: no hold variables
            self.validate(dispatch, config, auth, actions, clean)
        self.assertTrue(self.validate(dispatch, config, auth, actions, hold))
        for days in '234567':
            variables = {'KIT_DEV_HOLD_DAYS': days, 'KIT_DEV_RECOVERY_LIMIT': '4'}
            _, _, stored, _ = self.stored_and_actions(variables)
            self.assertTrue(self.validate(dispatch, config, stored, actions, variables), days)
            with self.assertRaises(ValueError):                     # another hold's days never validate
                self.validate(dispatch, config, stored, actions, dict(variables, KIT_DEV_HOLD_DAYS=str(int(days) % 6 + 2)))

    def test_a_normal_authorization_is_unchanged_and_a_hold_variable_does_not_stretch_it(self):
        clean = {'KIT_DEV_HOLD_DAYS': '', 'KIT_DEV_RECOVERY_LIMIT': ''}
        dispatch, config, auth, actions = self.stored_and_actions(clean)
        self.assertTrue(self.validate(dispatch, config, auth, actions, clean))
        with self.assertRaises(ValueError):
            self.validate(dispatch, config, auth, actions, {'KIT_DEV_HOLD_DAYS': '5', 'KIT_DEV_RECOVERY_LIMIT': '4'})

    @unittest.skipUnless((KIT / '.github/workflows/sandbox-kit-orchestrator-hackathon-hold.yml').is_file(), 'private workflow not shipped')
    def test_the_workflows_carry_the_hold_from_the_dispatch_to_the_preflight_and_the_start(self):
        wf = KIT / '.github/workflows'
        preflight, chain = (wf / 'sandbox-kit-chain-preflight.yml').read_text(), (wf / 'sandbox-kit-unattended-chain.yml').read_text()
        for text in (preflight, chain):
            self.assertIn('hold_days:', text.split('\njobs:\n', 1)[0])
            self.assertIn("default: \"\"", text.split('\njobs:\n', 1)[0])
        self.assertIn("KIT_DEV_HOLD_DAYS: ${{ inputs.hold_days || '' }}", preflight)
        self.assertIn("KIT_DEV_RECOVERY_LIMIT: ${{ inputs.hold_days && '4' || '' }}", preflight)
        jobs = build.split_jobs(chain)
        self.assertIn('hold_days: ${{ inputs.hold_days }}', jobs['preflight'])
        self.assertIn("KIT_DEV_HOLD_DAYS: ${{ inputs.hold_days }}", jobs['start'])
        self.assertIn("KIT_DEV_RECOVERY_LIMIT: ${{ inputs.hold_days && '4' || '' }}", jobs['start'])
        for name in (build.HACKATHON, build.SETUP):
            start = build.split_jobs((wf / name).read_text())['start']
            self.assertIn('hold_days: ${{ inputs.hold_days }}', start, name)
        self.assertNotIn('hold_days', build.source_jobs()['start'])          # the normal orchestrator is unchanged
        self.assertNotIn('hold_days', (wf / 'sandbox-kit-orchestrator.yml').read_text())


if __name__ == '__main__':
    unittest.main()

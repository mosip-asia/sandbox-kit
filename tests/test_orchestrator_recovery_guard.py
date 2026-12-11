"""The orchestrator's interrupted-chain operation tears the chain down, so it must never reach a held environment.

REAL: the checkpoint job's own shell steps read from the workflow file, chain_status, orchestrator_resume_checkpoint, ChainOwnership and ChainStateStore (every
scenario is built with their real conditional writes and state transitions), dev_continuation.hold/hold_complete with the write-once hold record, chain_gate, and the
workflow's own job conditions (tests/workflow_graph.py).
SIMULATED: S3 (an in-memory versioned object store) and the `gh` command (run metadata and the original run's log)."""
import datetime as dt
import json
import os
from pathlib import Path
import pickle
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

KIT = Path(__file__).resolve().parents[1]
for folder in ('tests', 'scripts/operations', 'scripts/implementation'):
    sys.path.insert(0, str(KIT / folder))

import chain_authorization_dispatch as dispatch
import chain_gate
import chain_ownership
import chain_state_store
import dev_continuation as dc
import dev_path
import kit_environments as ke
import workflow_graph
from recovery_guard_fakes import ACCOUNT, BUCKET, KMS, Store, VersionedS3

WORKFLOW = KIT / '.github/workflows/sandbox-kit-orchestrator.yml'
ORCHESTRATOR_PATH = '.github/workflows/sandbox-kit-orchestrator.yml'
HOLD_PATH = '.github/workflows/sandbox-kit-orchestrator-hackathon-hold.yml'
DEV_SETUP_PATH = '.github/workflows/sandbox-kit-orchestrator-dev-0-to-n.yml'
CONFIG = ke.load()
SHA, OTHER_SHA = 'a' * 40, 'b' * 40
RUN_ID, CHAIN = '45000000001', 'chain-45000000001'
GENERATION = 'gen-0123456789abcdef'
APPLIED = ('planned', 'authorized', 'applying', 'applied')
VERIFIED = APPLIED + ('verified',)
RDI, HACKATHON = ke.reference()['id'], 'hackathon-small'
TEARDOWN = ('end_teardown_review', 'end_teardown_plan', 'end_teardown_apply', 'end_inventory', 'end_release')


class Scenario:
    """One environment's protected store, built through the real writers."""

    def __init__(self, environment, stages, revision=SHA):
        self.environment, self.revision = environment, revision
        self.s3 = VersionedS3()
        now = dt.datetime.now(dt.timezone.utc)
        registered = ke.environment(environment, CONFIG)
        self.authorization = dispatch.build_authorization(
            environment=environment, lifecycle_scope='rehearsal-and-teardown', actor='operator', repository=CONFIG['github']['repository'],
            ref='refs/heads/' + CONFIG['github']['branch'], commit=revision, run_id=RUN_ID,
            config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(), lock_digests=dispatch._lock_digests(KIT), profile=registered['profile'],
            capabilities=dispatch._capabilities(environment, CONFIG), now=now - dt.timedelta(hours=4))
        self.store = Store(self.s3, environment, {CHAIN: self.authorization})
        self.identity = {'chain_id': CHAIN, 'deployment_generation': GENERATION, 'revision': revision}
        self.owner().acquire(authorization_id=CHAIN, **self.identity)
        etag, _ = self.state_store().create(CHAIN, GENERATION, revision)
        for stage, history in stages:
            for status in history:
                etag, _ = self.state_store().transition(etag, stage=stage, attempt=1, status=status, **self.identity)

    def common(self):
        return (self.s3, BUCKET, ACCOUNT, KMS, self.environment)

    def owner(self):
        return chain_ownership.ChainOwnership(*self.common(), storage_protection_verifier=self.store.storage_protection_verifier)

    def state_store(self):
        return chain_state_store.ChainStateStore(*self.common(), CHAIN, storage_protection_verifier=self.store.storage_protection_verifier)

    def state(self):
        return self.state_store().read()[0]

    def hold(self):
        """Record the hold exactly as the Selection-profile hold (complete) or the DEV setup (reference) writes it."""
        now = dt.datetime.now(dt.timezone.utc)
        digest = '%064x' % 9
        if ke.environment(self.environment, CONFIG)['profile'] == 'rdi-reference':
            state = self.state()
            state['stages'] = {stage: state['stages'][stage] for stage in dc.PRESERVED}      # the DEV hold is written before the platform apply
            record = dc.hold(state, self.authorization, {stage: {'outputs': digest} for stage in dc.PRESERVED}, digest, now)
        else:
            record = dc.hold_complete(self.state(), self.authorization, digest, now)
        dev_path.DevStore(*self.common(), self.store.storage_protection_verifier).write_hold(record)

    def release(self):
        self.owner().release(authorization_id=CHAIN, **self.identity)


def hackathon(mosip, **kwargs):
    return Scenario(HACKATHON, [('capacity', APPLIED), ('hosts', APPLIED), ('platform', APPLIED), ('mosip', mosip),
                                ('pause', APPLIED), ('resume', APPLIED)], **kwargs)


def reference(mosip, **kwargs):
    return Scenario(RDI, [('capacity', APPLIED), ('hosts', APPLIED), ('observation', APPLIED), ('rancher', APPLIED), ('platform', APPLIED), ('mosip', mosip)], **kwargs)


def original_run(path, title, status='completed'):
    return {'id': int(RUN_ID), 'path': path, 'display_title': title, 'status': status}


def started(environment, **kwargs):
    return original_run(ORCHESTRATOR_PATH, 'Orchestrator | start | ' + environment, **kwargs)


def held_run(environment, **kwargs):
    return original_run(HOLD_PATH, 'Selection-profile hold | ' + environment, **kwargs)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = workflow_graph.load(WORKFLOW)
        condition = cls.workflow['jobs']['resume_checkpoint']['if']
        cls.operation = condition.split("'")[1]            # the operation that reaches the checkpoint, as the workflow itself defines it

    def run_checkpoint(self, scenario, run, *, sha=SHA, gh_fails=False):
        """Run the checkpoint job's own `run` steps in order, stopping at the first failure. Returns (result, outputs, log)."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'scenario.pickle').write_bytes(pickle.dumps((scenario.s3, scenario.environment, scenario.store.records)))
            log = '\n'.join('runner ' + json.dumps(row) for row in (
                {'chain_id': CHAIN, 'stage': 'capacity', 'attempt': 1, 'review_sha256': 'c' * 64},
                {'chain_id': CHAIN, 'stage': 'mosip', 'attempt': 1, 'review_sha256': 'd' * 64, 'bundle_sha256': 'e' * 64}))
            (root / 'gh.json').write_text(json.dumps({'run': run, 'log': log, 'fails': gh_fails, 'repository': CONFIG['github']['repository']}))
            (root / 'bin').mkdir()
            gh = root / 'bin/gh'
            gh.write_text('#!%s\n' % sys.executable + textwrap.dedent('''\
                import json, sys
                data = json.load(open(%r))
                args = sys.argv[1:]
                if data['fails']:
                    sys.exit(1)
                if args == ['api', 'repos/%%s/actions/runs/%s' %% data['repository']]:
                    print(json.dumps(data['run']))
                elif args == ['run', 'view', %r, '--log']:
                    print(data['log'])
                else:
                    sys.exit('unexpected gh call: %%r' %% args)
                ''' % (str(root / 'gh.json'), RUN_ID, RUN_ID)))
            gh.chmod(0o700)
            output = root / 'output'
            output.touch()
            env = {'PATH': str(root / 'bin') + os.pathsep + os.environ['PATH'], 'HOME': str(root), 'PYTHONDONTWRITEBYTECODE': '1',
                   'PYTHONPATH': str(KIT / 'tests/recovery_guard_shim'), 'KIT_RECOVERY_SCENARIO': str(root / 'scenario.pickle'),
                   'KIT_ENVIRONMENT': scenario.environment, 'KIT_CHAIN_ID': CHAIN, 'GITHUB_SHA': sha, 'GITHUB_REPOSITORY': CONFIG['github']['repository'],
                   'GITHUB_OUTPUT': str(output), 'RUNNER_TEMP': str(root), 'AWS_SHARED_CREDENTIALS_FILE': os.devnull, 'AWS_CONFIG_FILE': os.devnull,
                   'AWS_EC2_METADATA_DISABLED': 'true'}
            text = ''
            result = 'success'
            for step in self.workflow['jobs']['resume_checkpoint']['steps']:
                if step.get('id') not in ('state', 'handoff'):
                    continue
                done = subprocess.run(['bash', '-c', step['run']], cwd=KIT, env=env, capture_output=True, text=True, timeout=60)
                text += done.stdout + done.stderr
                if done.returncode:
                    result = 'failure'
                    break
            outputs = dict(line.split('=', 1) for line in output.read_text().splitlines() if '=' in line)
            return result, outputs, text

    def graph(self, checkpoint, mosip_state='', operation=None):
        return workflow_graph.simulate(self.workflow, {'operation': operation or self.operation},
                                       {'resume_checkpoint': {'mosip_state': mosip_state},
                                        'destroy_check': {'teardown': 'true', 'public_entry_enabled': 'false'}},
                                       {'resume_checkpoint': checkpoint})

    def assert_nothing_destructive(self, results):
        for job in TEARDOWN + ('resume_verify',):
            self.assertEqual(results[job], 'skipped', job)

    def assert_refused(self, scenario, run, message=None, **kwargs):
        before = len(scenario.s3.writes)
        result, outputs, log = self.run_checkpoint(scenario, run, **kwargs)
        self.assertEqual(result, 'failure', log)
        if message:
            self.assertIn(message, log)
        self.assert_nothing_destructive(self.graph(result, outputs.get('mosip_state', '')))
        self.assertEqual(len(scenario.s3.writes), before)

    def gate_permits_teardown(self, scenario):
        return chain_gate.authorize(
            scenario.environment, CHAIN, 'teardown', 'plan',
            actions={'repository': CONFIG['github']['repository'], 'ref': 'refs/heads/' + CONFIG['github']['branch'], 'sha': SHA,
                     'actor': 'operator', 'triggering_actor': 'operator'},
            config=CONFIG, store=scenario.store)


class Held(Base):
    def test_the_teardown_gate_alone_would_permit_destroying_a_held_environment(self):
        """Why the checkpoint is the safeguard: nothing downstream knows about a hold."""
        for scenario in (hackathon(VERIFIED), reference(VERIFIED)):
            scenario.hold()
            self.assertEqual(self.gate_permits_teardown(scenario)['stage'], 'teardown')

    def test_a_held_hackathon_environment_is_refused(self):
        scenario = hackathon(VERIFIED)
        scenario.hold()
        self.assert_refused(scenario, held_run(HACKATHON), 'held environment')

    def test_a_held_reference_environment_is_refused(self):
        scenario = reference(VERIFIED)
        scenario.hold()
        self.assert_refused(scenario, original_run(DEV_SETUP_PATH, 'Dev setup | ' + RDI), 'held environment')

    def test_a_development_setup_chain_is_refused_even_without_a_hold_record(self):
        self.assert_refused(reference(VERIFIED), original_run(DEV_SETUP_PATH, 'Dev setup | ' + RDI), 'not an interrupted')

    def test_a_hold_record_refuses_even_when_the_original_run_looks_like_a_rehearsal(self):
        for scenario in (hackathon(VERIFIED), reference(APPLIED)):
            scenario.hold()
            self.assert_refused(scenario, started(scenario.environment), 'held environment')

    def test_a_start_on_a_held_environment_is_refused_by_ownership_and_destroys_nothing(self):
        scenario = hackathon(VERIFIED)
        scenario.hold()
        with self.assertRaises(chain_ownership.OwnershipConflict):
            scenario.owner().acquire(chain_id='chain-45000000002', deployment_generation='gen-fedcba9876543210', revision=SHA,
                                     authorization_id='chain-45000000002')
        results = workflow_graph.simulate(self.workflow, {'operation': 'start'}, {}, {'start': 'failure'})
        for job in ('capacity_apply', 'teardown_review', 'teardown_plan', 'teardown_apply', 'inventory', 'abandon') + TEARDOWN:
            self.assertEqual(results[job], 'skipped', job)


class InterruptedChain(Base):
    def test_verify_retry_removes_before_republication_for_both_profiles(self):
        for profile in ('rdi-reference', 'hackathon-small'):
            with self.subTest(profile=profile):
                inputs = {'operation': 'verify', 'profile': profile, 'retry_public_entry': True}
                outputs = {'op_check': {'public_entry_enabled': 'true'}}
                result = workflow_graph.simulate(self.workflow, inputs, outputs)
                for job in ('op_verify', 'op_public_entry_refresh', 'op_public_entry_publish',
                            'op_public_entry_public_probe', 'op_public_entry_private_probe'):
                    self.assertEqual(result[job], 'success', job)
                self.assertIn('op_public_entry_refresh', self.workflow['jobs']['op_public_entry_publish']['needs'])
                for failing in ('op_verify', 'op_public_entry_refresh'):
                    failed = workflow_graph.simulate(self.workflow, inputs, outputs, {failing: 'failure'})
                    self.assertEqual(failed['op_public_entry_publish'], 'skipped', failing)
                    self.assertEqual(failed['end_teardown_apply'], 'skipped', failing)
                for failing in ('op_public_entry_public_probe', 'op_public_entry_private_probe'):
                    failed = workflow_graph.simulate(self.workflow, inputs, outputs, {failing: 'failure'})
                    self.assertEqual(failed['op_public_entry_probe_cleanup'], 'success', failing)
                plain = workflow_graph.simulate(self.workflow, {'operation': 'verify', 'profile': profile}, outputs)
                self.assertEqual((plain['op_public_entry_refresh'], plain['op_public_entry_publish']), ('skipped', 'skipped'))

    def test_failed_public_entry_removal_blocks_interrupted_teardown(self):
        outputs = {'resume_checkpoint': {'mosip_state': 'verified'},
                   'destroy_check': {'teardown': 'true', 'public_entry_enabled': 'true'}}
        results = workflow_graph.simulate(self.workflow, {'operation': self.operation}, outputs,
                                          {'end_public_entry_remove': 'failure'})
        self.assertEqual(results['end_public_entry_remove'], 'failure')
        self.assertEqual(results['end_teardown_review'], 'skipped')
        self.assertEqual(results['end_teardown_apply'], 'skipped')

    def test_standalone_public_entry_recovery_never_triggers_environment_teardown(self):
        outputs = {'op_check': {'public_entry_enabled': 'true'}}
        for operation, job in (('resume', 'op_public_entry_publish'), ('pause', 'op_public_entry_remove')):
            with self.subTest(operation=operation):
                results = workflow_graph.simulate(self.workflow, {'operation': operation}, outputs, {job: 'failure'})
                self.assertEqual(results[job], 'failure')
                for teardown in ('teardown_review', 'teardown_apply', 'end_teardown_review', 'end_teardown_apply'):
                    self.assertEqual(results[teardown], 'skipped')

    def test_failed_external_probe_triggers_public_cleanup_without_environment_teardown(self):
        outputs = {'op_check': {'public_entry_enabled': 'true'}}
        results = workflow_graph.simulate(self.workflow, {'operation': 'resume'}, outputs,
                                          {'op_public_entry_public_probe': 'failure'})
        self.assertEqual(results['op_public_entry_publish'], 'success')
        self.assertEqual(results['op_public_entry_public_probe'], 'failure')
        self.assertEqual(results['op_public_entry_probe_cleanup'], 'success')
        self.assertEqual(results['end_teardown_review'], 'skipped')
        self.assertEqual(results['teardown_review'], 'skipped')

    def test_failed_private_probe_triggers_public_cleanup_without_environment_teardown(self):
        outputs = {'op_check': {'public_entry_enabled': 'true'}}
        results = workflow_graph.simulate(self.workflow, {'operation': 'resume'}, outputs,
                                          {'op_public_entry_private_probe': 'failure'})
        self.assertEqual(results['op_public_entry_public_probe'], 'success')
        self.assertEqual(results['op_public_entry_private_probe'], 'failure')
        self.assertEqual(results['op_public_entry_probe_cleanup'], 'success')
        self.assertEqual(results['end_teardown_review'], 'skipped')
        self.assertEqual(results['teardown_review'], 'skipped')

    def test_cancelled_probe_also_requires_public_cleanup(self):
        outputs = {'op_check': {'public_entry_enabled': 'true'}}
        for job in ('op_public_entry_public_probe', 'op_public_entry_private_probe'):
            with self.subTest(job=job):
                results = workflow_graph.simulate(self.workflow, {'operation': 'resume'},
                                                  outputs, {job: 'cancelled'})
                self.assertEqual(results['op_public_entry_probe_cleanup'], 'success')
                self.assertEqual(results['end_teardown_review'], 'skipped')

    def test_a_rehearsal_interrupted_after_the_apply_is_verified_then_torn_down(self):
        for scenario in (hackathon(APPLIED), reference(APPLIED)):
            result, outputs, log = self.run_checkpoint(scenario, started(scenario.environment))
            self.assertEqual((result, outputs.get('mosip_state')), ('success', 'applied'), log)
            self.assertEqual(outputs['capacity_bundle_sha256'], 'c' * 64)
            results = self.graph(result, 'applied')
            for job in TEARDOWN + ('resume_verify',):
                self.assertEqual(results[job], 'success', job)
            self.assertEqual(self.gate_permits_teardown(scenario)['stage'], 'teardown')

    def test_a_rehearsal_interrupted_after_verification_goes_straight_to_teardown(self):
        result, outputs, log = self.run_checkpoint(hackathon(VERIFIED), started(HACKATHON))
        self.assertEqual((result, outputs.get('mosip_state')), ('success', 'verified'), log)
        results = self.graph(result, 'verified')
        self.assertEqual(results['resume_verify'], 'skipped')
        for job in TEARDOWN:
            self.assertEqual(results[job], 'success', job)

    def test_a_hold_run_that_ended_without_recording_a_hold_can_still_be_cleaned_up(self):
        result, outputs, log = self.run_checkpoint(hackathon(VERIFIED), held_run(HACKATHON))
        self.assertEqual(result, 'success', log)

    def test_a_failed_checkpoint_or_verification_keeps_its_previous_meaning(self):
        self.assert_nothing_destructive(self.graph('failure', 'applied'))
        results = workflow_graph.simulate(self.workflow, {'operation': self.operation}, {'resume_checkpoint': {'mosip_state': 'applied'},
                                          'destroy_check': {'teardown': 'true', 'public_entry_enabled': 'false'}},
                                          {'resume_verify': 'failure'})
        self.assertEqual(results['end_teardown_apply'], 'success')

    def test_a_run_that_has_not_ended_is_refused(self):
        for status in ('in_progress', 'queued', 'waiting'):
            self.assert_refused(hackathon(VERIFIED), held_run(HACKATHON, status=status), 'not an interrupted')

    def test_only_the_two_workflows_that_tear_down_by_themselves_are_recoverable(self):
        for run in (original_run(ORCHESTRATOR_PATH, 'Orchestrator | deploy | ' + HACKATHON),
                    original_run(ORCHESTRATOR_PATH, 'Orchestrator | start | ' + RDI),
                    original_run(DEV_SETUP_PATH, 'Orchestrator | start | ' + HACKATHON),
                    dict(started(HACKATHON), id=1), {}):
            self.assert_refused(hackathon(VERIFIED), run, 'not an interrupted')

    def test_unreadable_run_metadata_or_hold_listing_refuses(self):
        self.assert_refused(hackathon(VERIFIED), started(HACKATHON), gh_fails=True)
        scenario = hackathon(VERIFIED)
        scenario.s3.unlistable = '/dev-path/holds/'
        self.assert_refused(scenario, started(HACKATHON))

    def test_the_existing_refusals_still_apply(self):
        released = Scenario(HACKATHON, [('capacity', APPLIED), ('mosip', VERIFIED), ('teardown', VERIFIED)])
        released.release()
        self.assert_refused(released, started(HACKATHON))
        self.assert_refused(hackathon(VERIFIED), started(HACKATHON), sha=OTHER_SHA)
        self.assert_refused(hackathon(('planned', 'authorized', 'applying')), started(HACKATHON))


class Operations(Base):
    def test_resume_starts_a_paused_deployment_and_reaches_no_teardown(self):
        options = [line.strip()[2:] for line in WORKFLOW.read_text().split('      operation:\n', 1)[1].split('      profile:\n', 1)[0].splitlines()
                   if line.strip().startswith('- ')]
        self.assertEqual(options, ['deploy', 'status', 'verify', 'pause', 'resume', 'destroy'])
        self.assert_nothing_destructive(self.graph('success', 'verified', operation='resume'))

    def test_the_teardown_jobs_run_only_for_the_explicit_operation(self):
        # `destroy` shares these jobs behind its own check and confirmation: see test_destroy_workflow.
        for operation in ('start', 'status', 'cancel', 'lock-drill'):
            self.assert_nothing_destructive(self.graph('success', 'verified', operation=operation))


if __name__ == '__main__':
    unittest.main()

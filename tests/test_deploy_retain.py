"""`deploy`: the orchestrator's own jobs through verification, then the environment is kept; every other ending tears down as `start` does.

REAL: the orchestrator workflow, evaluated by both offline job-condition models, and the generator of the development workflows. Neither model runs GitHub, and
cancellation is checked by evaluating the conditions with cancelled() true."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
for folder in ('tests', 'scripts/operations', 'scripts/implementation'):
    sys.path.insert(0, str(KIT / folder))

import dev_workflow_build as build
import test_reference_orchestrator_graph as strict
import workflow_graph

PATH = KIT / '.github/workflows/sandbox-kit-orchestrator.yml'
CLOSING = ('teardown_review', 'teardown_plan', 'teardown_apply', 'inventory', 'abandon')
LIFECYCLE = ('pause_review', 'pause_plan', 'pause_apply', 'resume_review', 'resume_plan', 'resume_apply')


class Deploy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = workflow_graph.load(PATH)
        cls.jobs = cls.workflow['jobs']

    def run_graph(self, operation, reference, fail=()):
        outputs = {('authorize_start', 'reference'): 'true' if reference else 'false', ('authorize_start', 'esignet_enabled'): 'false'}
        return strict.simulate(self.workflow, {'operation': operation}, outputs, fail=fail)

    def test_a_successful_deploy_verifies_keeps_and_tears_nothing_down(self):
        for reference in (False, True):
            results, order = self.run_graph('deploy', reference)
            for job in ('start', 'capacity_apply', 'hosts_deploy', 'platform_apply', 'mosip_apply', 'mosip_final', 'verify', 'keep_deployment'):
                self.assertEqual(results[job], 'success', (reference, job))
            for job in CLOSING + LIFECYCLE:
                self.assertEqual(results[job], 'skipped', (reference, job))
            self.assertEqual(('obs_apply' in order, 'ranch_apply' in order), (reference, reference))
            self.assertLess(order.index('verify'), order.index('keep_deployment'))

    def test_start_never_keeps_and_still_pauses_resumes_and_tears_down(self):
        for reference in (False, True):
            results, _ = self.run_graph('start', reference)
            self.assertEqual(results['keep_deployment'], 'skipped')
            for job in CLOSING + LIFECYCLE:
                self.assertEqual(results[job], 'success', job)

    def test_every_failure_of_a_deploy_stage_before_it_is_kept_tears_down_inventories_and_releases(self):
        for reference in (False, True):
            base, order = self.run_graph('deploy', reference)
            for failing in order:
                if failing in ('resolve_profile', 'authorize_start', 'shared_document', 'shared_gateway_start', 'tls_prepare', 'start', 'routing_diag', 'mosip_apply', 'chain_evidence') or failing in CLOSING:
                    continue
                results, after = self.run_graph('deploy', reference, fail=(failing,))
                with self.subTest(reference=reference, failing=failing):
                    if failing == 'artifact_prepare' or failing in ('capacity_review', 'capacity_plan'):
                        self.assertEqual((results['keep_deployment'], results['inventory'], results['abandon']), ('skipped', 'success', 'success'))
                    else:
                        self.assertNotEqual(results['keep_deployment'], 'success')
                        for job in CLOSING:
                            self.assertEqual(results[job], 'success', job)

    def test_tls_preparation_failure_happens_before_ownership_and_capacity(self):
        for reference in (False, True):
            results, _ = self.run_graph('deploy', reference, fail=('tls_prepare',))
            for job in ('start', 'capacity_apply', 'keep_deployment', 'teardown_apply', 'inventory', 'abandon'):
                self.assertEqual(results[job], 'skipped', job)

    def test_a_gateway_that_cannot_be_started_stops_the_deploy_before_ownership_and_capacity(self):
        for reference in (False, True):
            results, _ = self.run_graph('deploy', reference, fail=('shared_gateway_start',))
            for job in ('start', 'capacity_apply', 'keep_deployment', 'teardown_apply', 'inventory', 'abandon'):
                self.assertEqual(results[job], 'skipped', job)

    def test_a_stale_or_unverifiable_gateway_document_stops_the_deploy_before_ownership_and_capacity(self):
        for reference in (False, True):
            results, _ = self.run_graph('deploy', reference, fail=('shared_document',))
            for job in ('start', 'capacity_apply', 'keep_deployment', 'teardown_apply', 'inventory', 'abandon'):
                self.assertEqual(results[job], 'skipped', job)
            self.assertEqual(results['tls_prepare'], 'success')                       # independent of it, and harmless on its own

    def test_no_re_run_of_a_deploy_can_reach_its_teardown_and_start_re_runs_as_before(self):
        """GitHub re-runs a failed job and everything after it. A deploy that was kept after a MOSIP recovery pass shows as failed; on the re-run the consumed
        attempt is refused, verification does not succeed and the keep job is skipped. Nothing of that may tear the kept environment down."""
        for reference in (False, True):
            for failing in ('mosip_apply', 'verify', 'hosts_inspect', 'platform_apply'):
                outputs = {('authorize_start', 'reference'): 'true' if reference else 'false', ('authorize_start', 'esignet_enabled'): 'false'}
                fail = ('mosip_apply', 'mosip_apply_r1', 'mosip_apply_r2', 'mosip_apply_r3', 'mosip_apply_r4') if failing == 'mosip_apply' else (failing,)
                results, _ = strict.simulate(self.workflow, {'operation': 'deploy', 'run_attempt': '2'}, outputs, fail=fail)
                with self.subTest(reference=reference, failing=failing):
                    self.assertEqual([results[job] for job in CLOSING], ['skipped'] * len(CLOSING))
                again, _ = strict.simulate(self.workflow, {'operation': 'start', 'run_attempt': '2'}, outputs, fail=fail)
                self.assertEqual((again['teardown_review'], again['inventory']), ('success', 'success'))
        # nor may a re-run say "kept and running" about an environment the first attempt may already have destroyed
        outputs = {('authorize_start', 'reference'): 'false', ('authorize_start', 'esignet_enabled'): 'false'}
        results, _ = strict.simulate(self.workflow, {'operation': 'deploy', 'run_attempt': '2'}, outputs)
        self.assertEqual((results['keep_deployment'], results['teardown_review'], results['inventory']), ('skipped',) * 3)
        for job in ('teardown_review', 'inventory', 'abandon'):
            self.assertIn("(inputs.operation != 'deploy' || github.run_attempt == '1')", self.jobs[job]['if'], job)
        for job in ('teardown_plan', 'teardown_apply'):                # they follow only a successful review of this attempt
            self.assertIn("needs.teardown_review.result == 'success'" if job == 'teardown_plan' else "needs.teardown_plan.result == 'success'", self.jobs[job]['if'])

    def test_a_re_run_of_a_deploy_fails_through_a_job_that_waits_for_every_other_job(self):
        """"Re-run failed jobs" carries over what succeeded, and keep_deployment is held to the first attempt on purpose, so register-id and the public entry were skipped and the run
        ended green (7 and 9 Dec 2026). A job that is skipped in the first attempt stays skipped in a re-run unless it is a dependent of a job that failed (probe run 48448710790),
        so the refusal waits for every job: whichever one failed, it is evaluated again and fails the run."""
        job = 'refuse_deploy_rerun'
        for reference in (False, True):
            outputs = {('authorize_start', 'reference'): 'true' if reference else 'false', ('authorize_start', 'esignet_enabled'): 'false',
                       ('authorize_start', 'public_entry_enabled'): 'true'}
            first, _ = strict.simulate(self.workflow, {'operation': 'deploy'}, outputs)
            again, _ = strict.simulate(self.workflow, {'operation': 'deploy', 'run_attempt': '2'}, outputs)
            later, _ = strict.simulate(self.workflow, {'operation': 'start', 'run_attempt': '2'}, outputs)
            with self.subTest(reference=reference):
                self.assertEqual((first[job], again[job], later[job]), ('skipped', 'success', 'skipped'))
                for closing in CLOSING:
                    self.assertEqual(again[closing], 'skipped', closing)         # a re-run still reaches no teardown
        # it waits for every job a deploy can run: only the other operations' families are left out, and a job added later must be added here
        other = ('drill_', 'destroy_', 'end_', 'op_')
        every_deploy_job = {name for name in self.jobs if name != job and (name == 'end_shared_gateway_release' or not name.startswith(other))
                            and name not in ('status', 'cancel', 'resume_checkpoint', 'resume_verify', 'chain_evidence') + LIFECYCLE}
        self.assertEqual(set(self.jobs[job]['needs']), every_deploy_job)
        self.assertIn("needs.resolve_profile.result == 'success'", self.jobs[job]['if'])
        self.assertIn('exit 1', ' '.join(str(step.get('run', '')) for step in self.jobs[job]['steps']))

    def test_every_job_that_does_work_in_the_called_workflows_refuses_a_re_run_of_a_deploy_as_its_first_step(self):
        """"Re-run failed jobs" re-runs only the failed jobs of a called workflow and carries the rest over (probe run 48447505677: `precheck` succeeded and was carried over, only
        `application` ran again). A refusal in one job is bypassed when another is the one that failed, so every job carries it, ahead of anything else. The jobs are read from
        each workflow, so a job added later is checked too."""
        wanted = {
            'sandbox-kit-unattended-chain.yml': ("github.event.inputs.operation == 'deploy' && github.run_attempt != '1'", ('authorize', 'start', 'credentials')),
            'sandbox-kit-app-update.yml': ("inputs.refuse_rerun && github.run_attempt != '1'", None),
            'sandbox-kit-reference-stages.yml': ("inputs.refuse_rerun && github.run_attempt != '1'", None),
            'sandbox-kit-node-alerts.yml': ("inputs.refuse_rerun && github.run_attempt != '1'", None),
            'sandbox-kit-chain-private-probe.yml': ("inputs.refuse_rerun && github.run_attempt != '1'", None),
            'sandbox-kit-orchestrator.yml': ("inputs.operation == 'deploy' && github.run_attempt != '1'", ('authorize_start',)),
        }
        for name, (condition, listed) in wanted.items():
            workflow = workflow_graph.load(KIT / '.github/workflows' / name)
            jobs = listed or [job for job, body in workflow['jobs'].items() if 'steps' in body]
            self.assertTrue(jobs, name)
            for job in jobs:
                with self.subTest(workflow=name, job=job):
                    first = workflow['jobs'][job]['steps'][0]
                    self.assertEqual(first['name'], 'Refuse a re-run of a deploy')
                    self.assertIn(condition, first['if'])
                    self.assertIn('exit 1', first['run'])
                    self.assertNotIn('uses', first)
            if listed is None:                                                    # only the orchestrator's post-keep deploy jobs turn it on; every other caller leaves it off
                on = workflow.get('on') or workflow.get(True)
                self.assertEqual(on['workflow_call']['inputs']['refuse_rerun'], {'required': False, 'type': 'boolean', 'default': False}, name)

    def test_only_the_jobs_after_the_keep_turn_the_refusal_on_and_they_are_let_through_on_a_re_run(self):
        """The keep clause of the post-keep jobs is widened so a re-run evaluates them again and their called workflow refuses (probe 48452231064: only `application` re-ran,
        its first step failed it, the run ended red). Everything else in their conditions (operation, profile, public access) is unchanged."""
        on = {name for name, job in self.jobs.items() if (job.get('with') or {}).get('refuse_rerun') is True}
        self.assertEqual(on, {'register_app', 'public_entry_publish', 'public_entry_private_probe', 'public_entry_probe_cleanup', 'node_alerts'})
        for name in ('register_app', 'public_entry_publish', 'node_alerts'):
            condition = self.jobs[name]['if']
            self.assertIn("(needs.keep_deployment.result == 'success' || github.run_attempt != '1')", condition, name)
            self.assertIn("inputs.operation == 'deploy'", condition, name)
            self.assertNotIn("needs.keep_deployment.result == 'success' &&", condition, name)
        self.assertIn("needs.authorize_start.outputs.public_entry_enabled == 'true'", self.jobs['public_entry_publish']['if'])
        self.assertIn("needs.register_app.result == 'success'", self.jobs['public_entry_publish']['if'])
        for name in self.jobs:
            if name not in on:
                self.assertNotIn('refuse_rerun', str(self.jobs[name].get('with') or {}), name)

    def test_pause_resume_and_verify_run_only_their_own_jobs_and_can_never_tear_down(self):
        expected = {'pause': ['op_check', 'op_review', 'op_plan', 'op_apply'],
                    'resume': ['op_check', 'op_review', 'op_plan', 'op_apply', 'op_verify'], 'verify': ['op_check', 'op_verify']}
        for operation, jobs in expected.items():
            jobs = ['resolve_profile'] + jobs
            results, order = strict.simulate(self.workflow, {'operation': operation}, {})
            self.assertEqual(order, jobs, operation)
            for failing in jobs:
                results, order = strict.simulate(self.workflow, {'operation': operation}, {}, fail=(failing,))
                after = jobs[jobs.index(failing) + 1:]
                with self.subTest(operation=operation, failing=failing):
                    # a failed verification also takes the read-only routing diagnostic (not a gate); a failure anywhere else takes nothing more
                    self.assertEqual(order, jobs[:jobs.index(failing) + 1] + (['op_routing_diag'] if failing == 'op_verify' else []))
                    self.assertEqual(results['op_routing_diag'], 'success' if failing == 'op_verify' else 'skipped')
                    for job in after + list(CLOSING) + ['end_teardown_review', 'end_teardown_apply', 'end_release', 'capacity_apply', 'keep_deployment']:
                        self.assertEqual(results[job], 'skipped', job)
        for operation in ('start', 'deploy', 'destroy', 'status'):
            results, _ = strict.simulate(self.workflow, {'operation': operation}, {})
            self.assertEqual({results[j] for j in ('op_check', 'op_review', 'op_plan', 'op_apply', 'op_verify', 'op_routing_diag')}, {'skipped'}, operation)
        self.assertNotIn('op_journey', self.jobs)
        for job in ('op_review', 'op_plan', 'op_apply'):
            self.assertEqual(self.jobs[job]['with']['operation_authorization_id'], '${{ needs.op_check.outputs.authorization_id }}')
        condition = str(self.jobs['op_verify']['if'])
        results = {name: 'success' for name in self.jobs}
        self.assertFalse(strict.evaluate(condition.replace('!cancelled()', 'False'), results, {}, {'operation': 'resume'}))
        for job in ('op_review', 'op_plan', 'op_apply', 'op_verify'):
            called = workflow_graph.load(KIT / '.github/workflows' / Path(self.jobs[job]['uses']).name)
            declared = called.get('on', called.get('true'))['workflow_call']['inputs']
            self.assertTrue(set(self.jobs[job]['with']) <= set(declared), job)
            self.assertTrue({name for name, spec in declared.items() if spec.get('required')} <= set(self.jobs[job]['with']), job)

    def keep_summary(self):
        """Run the keep job's own shell step."""
        step = self.jobs['keep_deployment']['steps'][-1]
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory, 'summary')
            done = subprocess.run(['bash', '-euo', 'pipefail', '-c', step['run']], capture_output=True, text=True, check=True,
                                  env={'KIT_ENVIRONMENT': 'hackathon-small', 'KIT_CHAIN_ID': 'chain-1',
                                       'GITHUB_STEP_SUMMARY': str(summary), 'PATH': os.environ['PATH']})
            return summary.read_text(), done.stdout

    def test_the_kept_deployment_is_reported_verified_and_says_how_to_destroy(self):
        text, output = self.keep_summary()
        self.assertIn('Deployment kept and verified', text)
        self.assertIn('Workload verification passed', text)
        self.assertNotIn('journey', (text + output).lower())
        self.assertNotIn('NOT FULLY VERIFIED', text + output)
        self.assertIn('operation `destroy`', text)
        self.assertIn('costs money', text)
        self.assertNotIn('KIT_JOURNEY', self.jobs['keep_deployment']['env'])

    def test_deploy_with_esignet_is_refused_before_anything_is_built_and_start_is_not(self):
        script = self.jobs['authorize_start']['steps'][-2]['run'].split("python3 - <<'PY'\n", 1)[1].rsplit('PY', 1)[0]
        self.assertEqual(self.jobs['authorize_start']['env']['KIT_OPERATION'], '${{ inputs.operation }}')
        import profile_selection
        for operation, refused in (('deploy', True), ('start', False)):
            with tempfile.TemporaryDirectory() as directory, mock.patch.object(profile_selection, 'for_environment', return_value={}), \
                    mock.patch.object(profile_selection, 'load', return_value={}), mock.patch.object(profile_selection, 'enabled_groups', return_value=['esignet']), \
                    mock.patch.dict(os.environ, {'KIT_ENVIRONMENT': 'hackathon-small', 'KIT_OPERATION': operation, 'GITHUB_OUTPUT': directory + '/out'}):
                previous = os.getcwd()
                os.chdir(KIT)
                try:
                    if refused:
                        with self.assertRaises(SystemExit):
                            exec(script, {})
                    else:
                        exec(script, {})
                finally:
                    os.chdir(previous)

    def test_a_failed_start_of_a_second_deploy_touches_nothing(self):
        """Ownership refuses it; no teardown, inventory or release may follow for the environment that is already there."""
        for operation in ('deploy', 'start'):
            results, _ = self.run_graph(operation, False, fail=('start',))
            for job in CLOSING + ('keep_deployment', 'capacity_apply', 'end_teardown_apply', 'end_release'):
                self.assertEqual(results[job], 'skipped', (operation, job))

    def test_a_cancelled_deploy_is_not_kept_and_its_teardown_conditions_still_hold(self):
        condition = str(self.jobs['keep_deployment']['if'])
        results = {name: 'success' for name in self.jobs}
        self.assertFalse(strict.evaluate(condition.replace('!cancelled()', 'False'), results, {}, {'operation': 'deploy'}))
        results.update(keep_deployment='skipped')
        outputs = {}
        self.assertTrue(strict.evaluate(str(self.jobs['teardown_review']['if']), results, outputs, {'operation': 'deploy'}))
        self.assertTrue(strict.evaluate(str(self.jobs['inventory']['if']), results, outputs, {'operation': 'deploy'}))
        for job in ('teardown_review', 'inventory', 'abandon'):
            self.assertIn('keep_deployment', self.jobs[job]['needs'])
            self.assertIn("needs.keep_deployment.result != 'success'", self.jobs[job]['if'])

    def test_a_deploy_run_is_not_admitted_to_the_interrupted_chain_teardown(self):
        import orchestrator_resume_checkpoint as checkpoint
        run = {'id': 123456, 'path': '.github/workflows/sandbox-kit-orchestrator.yml', 'display_title': 'Orchestrator | deploy | hackathon-small', 'status': 'completed'}
        with self.assertRaises(checkpoint.RecoveryRefused):
            checkpoint.require_interrupted('hackathon-small', 'chain-123456', original_run=run, held=False)

    def test_the_generated_development_workflows_carry_nothing_of_deploy(self):
        for name, text in build.build_all().items():
            self.assertNotIn('keep_deployment', text, name)
            self.assertNotIn("operation == 'deploy'", text, name)
            self.assertNotIn("operation != 'deploy'", text, name)
            path = KIT / '.github/workflows' / name
            if path.is_file():
                self.assertEqual(text, path.read_text(), name)


if __name__ == '__main__':
    unittest.main()

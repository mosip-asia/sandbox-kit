"""`pause`, `resume` and `verify` as the orchestrator runs them: the operation check, then the existing lifecycle review, plan, apply and verification code.

REAL: deployment_lifecycle.operation_check and its command, the ownership, chain state, authorization and claim stores, chain_capacity_lifecycle_review, chain_gate,
reference_stages.lifecycle_plan, chain_plan_evidence, chain_apply, both profiles' host stop/start code, and chain_verify.verify including the source rebinding a newer
commit needs. SIMULATED: S3, EC2, GitHub listings, the retained bundle's contents, Terraform and the workload checks."""
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
for folder in ('tests', 'scripts/operations', 'scripts/implementation'):
    sys.path.insert(0, str(KIT / folder))

import chain_apply
import chain_capacity_lifecycle_review
import chain_gate
import chain_journey_evidence
import chain_mark
import chain_plan_evidence
import chain_stage_output
import chain_verify
import deployment_lifecycle as lifecycle
import deployment_store
import kit_environments as ke
import profile_capacity
import reference_capacity
import reference_stages
import review_preparation
from test_deployment_lifecycle import (CHAIN, CONFIG, DEPLOY_SHA, HACKATHON, LATER_SHA, NOW, RDI, REF, REPOSITORY, SECOND, Deployment, Interrupted)
from test_repeated_operations import LaterRun, Machines


from test_deployment_lifecycle import setUpModule, tearDownModule  # noqa: F401  the operators these deployments are worked on by

class Operate(LaterRun):
    def deployed(self, environment=HACKATHON):
        deployment = self.deployment(environment)
        deployment.transition('mosip', 1, 'verified')
        self.retain_review(deployment)
        return deployment

    def retain_review(self, deployment):
        review = {'environment': deployment.environment, 'kit_revision': DEPLOY_SHA, 'expires_at': (NOW - dt.timedelta(days=43)).isoformat(),
                  'stages': {'mosip': {'approved': False, 'capacity_apply_allowed': False, 'bound_files': [
                      {'path': review_preparation.SOURCE + 'upstream-lock.json', 'sha256': '0' * 64, 'private': False},
                      {'path': review_preparation.BUNDLE + 'contract.json', 'sha256': 'd' * 64, 'private': True}]}}}
        files = {'stage.json': json.dumps(review).encode(), 'bundle.tar': b'sealed'}
        work = self.folder()
        for name, raw in files.items():
            (work / name).write_bytes(raw)
        original = deployment.s3.head_object

        def head(**kwargs):
            item = deployment.s3.objects.get(kwargs['Key'])
            if item is None:
                return original(**kwargs)
            return {**original(**kwargs), 'ContentLength': len(item['Body']), 'ServerSideEncryption': item['ServerSideEncryption'],
                    'SSEKMSKeyId': item['SSEKMSKeyId'], 'VersionId': item['VersionId']}
        deployment.s3.head_object = head
        chain_stage_output.retain(deployment.environment, CHAIN, 'mosip', 'plan', 1, work, list(files), store=deployment.store)

    def check(self, deployment, operation, *, run_id=None, runs=None):
        run_id = run_id or deployment.next_run()
        if runs:
            deployment.runs += runs
        actions = deployment.actions(SECOND)
        event = {'sender': {'login': 'colleague', 'id': SECOND}, 'repository': {'full_name': REPOSITORY}}
        return lifecycle.operation_check(
            deployment.environment, operation, run_id=run_id, actions=actions, event=event, config=CONFIG, store=deployment.store,
            collectors=deployment.collectors(), instances=lambda: [h['State']['Name'] for h in self.machines.hosts.values()],
            reconcile_guard=lambda: deployment.reconcile(int(run_id)),
            read_json_for=lambda chain: deployment_store.evidence_reader(deployment.store, deployment.environment, chain), now=NOW), actions

    def host_operation(self, deployment, action, die_after=None):
        """The check, then the jobs the orchestrator runs for pause or resume, using exactly what the check wrote."""
        result, actions = self.check(deployment, action)
        self.last_actions = actions
        operation = result['authorization_id']
        environment = deployment.environment
        uploaded = {}

        def upload(directory, bucket, env, digest):
            uploaded.update({p.name: p.read_bytes() for p in Path(directory).iterdir()})
        with mock.patch.dict(os.environ, {'KIT_OPERATION_AUTHORIZATION_ID': operation, 'GITHUB_RUN_ID': operation[6:]}):
            built = chain_capacity_lifecycle_review.build(
                environment, result['chain_id'], action, actions=actions, config=CONFIG, store=deployment.store, inventory_reader=lambda: self.machines.inventory,
                describe=self.machines.describe, sources=[], uploader=upload, workdir=self.folder())
            bundle = self.folder()
            for name, raw in uploaded.items():
                (bundle / name).write_bytes(raw)
                (bundle / name).chmod(0o600)
            review = json.loads(uploaded['stage.json'])
            stage = review['stages']['capacity']
            local = str(bundle) + '/'
            stage['inventory']['path'] = local + 'inventory.json'
            for row in stage['bound_files']:
                row['path'] = row['path'].replace(review_preparation.BUNDLE, local)
            work = self.folder()
            planned = reference_stages.lifecycle_plan(stage, self.machines.commands(work))
            candidate = planned['capacity'] if 'capacity' in planned else planned
            (work / 'proposed-stage.json').write_text(json.dumps(dict(review, stages={'capacity': candidate}), indent=2) + '\n')
            retained = chain_plan_evidence.retain(environment, CHAIN, action, built['attempt'], work, store=deployment.store, review_stage='capacity')
            applying = self.folder()
            chain_apply.prepare(environment, CHAIN, action, retained['review_sha256'], retained['plan_sha256'], NOW, applying, actions=actions, config=CONFIG,
                                store=deployment.store, action=action, review_stage='capacity')
        approved = json.loads((applying / 'approved-stage.json').read_bytes())['stages']['capacity']
        self.machines.die_after = die_after
        (reference_capacity if environment == RDI else profile_capacity).lifecycle(action, approved, self.machines.commands(self.folder()))
        chain_mark.mark(environment, CHAIN, action, built['attempt'], 'applied', store=deployment.store)
        return result

    def verify(self, deployment, sha=LATER_SHA):
        """The check's own outputs handed to the verification job."""
        result, _ = self.check(deployment, 'verify')
        document = b'{"resource_changes": []}'
        plan_file = self.folder() / 'plan.json'
        plan_file.write_bytes(document)
        planned = {'approved': False, 'capacity_apply_allowed': False, 'plan_path': str(plan_file), 'plan_json_path': str(plan_file),
                   'plan_json_sha256': hashlib.sha256(document).hexdigest()}
        seen = {}

        def plan_stage(name, stage, commands, prefix):
            seen['bound'] = {row['path']: row['sha256'] for row in stage['bound_files']}
            return {'mosip': planned}
        with mock.patch.dict(os.environ, {'GITHUB_SHA': sha, 'KIT_OPERATION_GUARD': 'environment/' + deployment.environment}), mock.patch('hosts_apply.extract'), \
                mock.patch.object(reference_stages, 'prepare_bundle_tools'), mock.patch.object(reference_stages, 'plan_stage', side_effect=plan_stage), \
                mock.patch.object(reference_stages, 'run_stages', return_value={'workload_verification': {'workloads': 51}}):
            summary, _ = chain_verify.verify(deployment.environment, result['chain_id'], int(result['mosip_attempt']), result['mosip_review_sha256'],
                                             result['mosip_bundle_sha256'], self.folder(), store=deployment.store)
        return summary, seen


    def journey(self, deployment, result, actions, *, die_at=None):
        """The browser journey job of `resume` or `verify`, step by step with the real evidence, gate and mark code; the browser itself is not run."""
        environment, operation = deployment.environment, result['authorization_id']

        def reached(point):
            if die_at == point:
                raise Interrupted()
        with mock.patch.dict(os.environ, {'KIT_OPERATION_AUTHORIZATION_ID': operation, 'GITHUB_RUN_ID': operation[6:]}):
            planned = chain_journey_evidence.retain(environment, CHAIN, result['mosip_review_sha256'], 'vpn-journey', None, store=deployment.store, now=NOW)
            reached('planned')
            chain_gate.authorize(environment, CHAIN, 'vpn-journey', 'journey', actions=actions, config=CONFIG, store=deployment.store, now=NOW,
                                 review_sha256=planned['review_sha256'], plan_sha256=planned['plan_sha256'],
                                 review_issued_at=dt.datetime.fromisoformat(planned['review_issued_at'].replace('Z', '+00:00')))
            reached('authorized')
            for status in ('applying', 'applied', 'verified'):
                chain_mark.mark(environment, CHAIN, 'vpn-journey', planned['attempt'], status, store=deployment.store)
                reached(status)
        return planned['attempt']


class RepeatedJourney(Operate):
    def test_the_journey_is_repeated_after_every_resume_and_verify_under_that_runs_own_authorization(self):
        for environment in (HACKATHON, RDI):
            with self.subTest(environment=environment):
                deployment = self.deployed(environment)
                for status in ('planned', 'authorized', 'applying', 'applied', 'verified'):       # the deploy run's own journey
                    deployment.transition('vpn-journey', 1, status)
                numbers = []
                for cycle in (1, 2):
                    self.host_operation(deployment, 'pause')
                    result = self.host_operation(deployment, 'resume')
                    numbers.append(self.journey(deployment, result, self.last_actions))
                result, actions = self.check(deployment, 'verify')
                numbers.append(self.journey(deployment, result, actions))
                self.assertEqual(numbers, [2, 3, 4])
                self.assertEqual(self.attempts(deployment, 'vpn-journey'), ['verified'] * 4)

    def test_a_journey_lost_at_any_point_is_settled_by_the_next_operation(self):
        for point in ('planned', 'authorized', 'applying', 'applied'):
            with self.subTest(point=point):
                deployment = self.deployed()
                result, actions = self.check(deployment, 'verify')
                with self.assertRaises(Interrupted):
                    self.journey(deployment, result, actions, die_at=point)
                again, actions = self.check(deployment, 'verify')
                # `applied` already allows a new attempt (the stage is repeatable); every earlier point is an open attempt that is ended first
                self.assertEqual([row['was'] for row in again['settled']], [] if point == 'applied' else [point])
                self.assertEqual(self.journey(deployment, again, actions), 2)

    def test_an_uploaded_journey_intent_without_state_burns_that_number(self):
        deployment = self.deployed()
        deployment.put('environments/%s/chains/%s/vpn-journey/journey/1/journey-intent.json' % (HACKATHON, CHAIN), b'{}')
        result, actions = self.check(deployment, 'verify')
        self.assertEqual([row['was'] for row in result['settled']], ['evidence_without_state'])
        self.assertEqual(self.journey(deployment, result, actions), 2)

    def test_a_journey_cannot_run_without_a_covering_authorization(self):
        deployment = self.deployed()
        result, actions = self.check(deployment, 'pause')
        planned = chain_journey_evidence.retain(HACKATHON, CHAIN, 'a' * 64, 'vpn-journey', None, store=deployment.store, now=NOW)
        with mock.patch.dict(os.environ, {'KIT_OPERATION_AUTHORIZATION_ID': result['authorization_id'], 'GITHUB_RUN_ID': result['authorization_id'][6:]}):
            with self.assertRaises(chain_gate.GateRefused):
                chain_gate.authorize(HACKATHON, CHAIN, 'vpn-journey', 'journey', actions=actions, config=CONFIG, store=deployment.store, now=NOW,
                                     review_sha256=planned['review_sha256'], plan_sha256=planned['plan_sha256'], review_issued_at=NOW)
        with self.assertRaises(ValueError):
            chain_journey_evidence.retain(HACKATHON, CHAIN, 'a' * 64, 'esignet-journey', None, store=deployment.store, now=NOW)


class JourneyWiring(unittest.TestCase):
    def test_resume_and_verify_pass_their_authorization_and_every_journey_step_uses_the_planned_attempt(self):
        import workflow_graph
        workflows = KIT / '.github/workflows'
        called = workflow_graph.load(workflows / 'sandbox-kit-chain-small-vpn-journey.yml')['jobs']['journey']
        self.assertEqual(called['env']['KIT_OPERATION_AUTHORIZATION_ID'], '${{ inputs.operation_authorization_id }}')
        text = (workflows / 'sandbox-kit-chain-small-vpn-journey.yml').read_text()
        self.assertNotIn('--attempt 1', text)
        self.assertIn('--stage vpn-journey --attempt next', text)
        self.assertEqual(text.count('ATTEMPT: ${{ steps.plan.outputs.attempt }}'), 4)
        for workflow, kind in (('sandbox-kit-chain-small-vpn-journey.yml', 'browser-journey'), ('sandbox-kit-chain-cluster-verify.yml', 'workloads')):
            steps = next(iter(workflow_graph.load(workflows / workflow)['jobs'].values()))['steps']
            names = [step.get('id') or step.get('name') for step in steps]
            mark = next(step for step in steps if 'verification_record.py mark' in step.get('run', ''))
            self.assertEqual(('continue-on-error' in mark, 'if' in mark, '--kind ' + kind in mark['run']), (False, False, True))
            for earlier in steps[:names.index('mark')]:                # only identity and credential steps come first: nothing that exercises the environment
                self.assertNotRegex(earlier.get('run', ''), r'wg-quick|apt-get|terraform|small_vpn_journey|chain_verify')
            record = next(step for step in steps if 'verification_record.py record' in step.get('run', ''))
            self.assertIn('--kind ' + kind, record['run'])
            self.assertIn('!cancelled()', record['if'])
            self.assertTrue(record['continue-on-error'])                    # a lost record never destroys a deploy; status then reports the result as not current
            self.assertLess(names.index('mark'), names.index('journey' if kind == 'browser-journey' else 'verification'))


class TwoCycles(Operate):
    def test_two_full_cycles_with_verification_at_a_newer_commit_for_both_profiles(self):
        for environment in (HACKATHON, RDI):
            with self.subTest(environment=environment):
                deployment = self.deployed(environment)
                for cycle in (1, 2):
                    self.host_operation(deployment, 'pause')
                    self.assertEqual(self.machines.states(), ['stopped'])
                    with self.assertRaises(lifecycle.LifecycleRefused) as caught:
                        self.check(deployment, 'verify')
                    self.assertEqual(caught.exception.code, 'not_running')
                    resumed = self.host_operation(deployment, 'resume')
                    self.assertEqual((self.machines.states(), resumed['mosip_attempt']), (['running'], 1))
                    summary, seen = self.verify(deployment)
                    self.assertEqual((summary['verification']['workloads'], summary['first_verification'], summary['verified_at_commit'], summary['deployed_commit']),
                                     (51, False, LATER_SHA, DEPLOY_SHA))
                    # source rows follow the running commit; protected bundle inputs keep their reviewed digest
                    self.assertEqual(seen['bound'][review_preparation.SOURCE + 'upstream-lock.json'], hashlib.sha256((KIT / 'upstream-lock.json').read_bytes()).hexdigest())
                    self.assertEqual(seen['bound'][review_preparation.BUNDLE + 'contract.json'], 'd' * 64)
                self.assertEqual((self.attempts(deployment, 'pause'), self.attempts(deployment, 'resume')), (['applied'] * 2, ['applied'] * 2))
                self.assertTrue(deployment.destroy()['teardown'])

    def test_interrupted_pause_and_resume_are_settled_by_the_next_check_and_completed(self):
        deployment = self.deployed()
        with self.assertRaises(Interrupted):
            self.host_operation(deployment, 'pause', die_after=1)
        self.assertEqual(self.attempts(deployment, 'pause'), ['applying'])
        result = self.host_operation(deployment, 'pause')
        self.assertEqual([row['was'] for row in result['settled']], ['applying'])
        self.assertEqual((self.attempts(deployment, 'pause'), self.machines.states()), (['failed', 'applied'], ['stopped']))
        with self.assertRaises(Interrupted):
            self.host_operation(deployment, 'resume', die_after=1)
        self.assertEqual(self.machines.states(), ['running', 'stopped'])
        self.host_operation(deployment, 'pause')                     # reversed instead of repeated
        self.host_operation(deployment, 'resume')
        self.assertEqual((self.machines.states(), self.attempts(deployment, 'resume')), (['running'], ['failed', 'applied']))

    def test_a_runner_lost_between_plan_evidence_and_state_does_not_block_the_next_attempt(self):
        deployment = self.deployed()
        prefix = 'environments/%s/chains/%s/pause/plan/1/plan-evidence.json' % (HACKATHON, CHAIN)
        deployment.put(prefix, b'{}')
        result = self.host_operation(deployment, 'pause')
        self.assertEqual([row['was'] for row in result['settled']], ['evidence_without_state'])
        self.assertEqual(self.attempts(deployment, 'pause'), ['expired', 'applied'])


class Refusals(Operate):
    def test_held_public_entry_operations_get_fresh_scoped_authorization(self):
        for operation, actions in (('publish-public-entry', ['cleanup', 'deploy', 'plan']),
                                   ('unpublish-public-entry', ['cleanup', 'plan'])):
            with self.subTest(operation=operation):
                deployment = self.deployed(RDI)
                result, _ = self.check(deployment, operation)
                self.assertTrue(result['public_entry_enabled'])
                expected = {'public-entry': actions}
                if operation == 'publish-public-entry':
                    expected['vpn-journey'] = ['journey']
                self.assertEqual(deployment.store.read(result['authorization_id'])[0]['stages'], expected)

    def test_public_entry_recovery_is_authorized_and_an_open_attempt_is_settled(self):
        deployment = self.deployed(RDI)
        for state in ('planned', 'authorized', 'applying'):
            deployment.transition('public-entry', 1, state)
        result, actions = self.check(deployment, 'pause')
        record = deployment.store.read(result['authorization_id'])[0]
        self.assertEqual(record['stages']['public-entry'], ['cleanup', 'plan'])
        self.assertEqual(deployment.state()['stages']['public-entry'][-1][-1], 'failed')
        self.assertTrue(result['public_entry_enabled'])
        self.assertEqual(result['capacity_review_sha256'], deployment.review_sha)
        plan = chain_gate.authorize(RDI, CHAIN, 'public-entry', 'plan', actions=actions, config=CONFIG,
                                    store=deployment.store, operation=result['authorization_id'])
        self.assertEqual(plan['attempt'], 2)

    def test_public_entry_interrupted_attempts_are_settled_before_pause(self):
        for history, expected in ((('planned',), 'expired'), (('planned', 'authorized'), 'failed'),
                                  (('planned', 'authorized', 'applying'), 'failed'),
                                  (('planned', 'authorized', 'applying', 'applied'), 'applied'),
                                  (('planned', 'authorized', 'applying', 'applied', 'verified'), 'verified'),
                                  (('planned', 'authorized', 'failed'), 'failed'),
                                  (('planned', 'expired'), 'expired')):
            with self.subTest(history=history):
                deployment = self.deployed(RDI)
                for status in history:
                    deployment.transition('public-entry', 1, status)
                result, _ = self.check(deployment, 'pause')
                self.assertTrue(result['public_entry_enabled'])
                self.assertEqual(deployment.state()['stages']['public-entry'][-1][-1], expected)

    def refused(self, deployment, operation, code, **kwargs):
        before = len(deployment.s3.writes)
        with self.assertRaises(lifecycle.LifecycleRefused) as caught:
            self.check(deployment, operation, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(len(deployment.s3.writes), before)

    def test_only_a_completed_idle_deployment_takes_the_operations(self):
        for operation in ('pause', 'resume', 'verify'):
            self.deployment(HACKATHON)
            deployment = Deployment(HACKATHON, later=('hosts', 'platform'))
            self.refused(deployment, operation, 'not_deployed')
            self.refused(Deployment(HACKATHON, held=False), operation, 'nothing_deployed')
            deployment = self.deployed()
            self.refused(deployment, operation, 'another_run_live', runs=[('46000000000', 'in_progress')])
            self.refused(deployment, operation, 'deployment_run_live', runs=[('45000000001', 'in_progress')])
            deployment.runs = []
            deployment.put(deployment.lock_key(), b'{}')
            self.refused(deployment, operation, 'state_lock_held')
            torn = self.deployed()
            for status in ('planned', 'authorized', 'applying'):
                torn.transition('teardown', 1, status)
            self.refused(torn, operation, 'not_deployed')
            never = Deployment(HACKATHON)                                  # MOSIP applied but never verified
            self.refused(never, operation, 'not_deployed')
        self.refused(self.deployed(), 'destroy', 'operation')

    def test_a_destroy_that_never_started_applying_leaves_the_deployment_usable(self):
        for history in (('planned',), ('planned', 'expired'), ('planned', 'authorized', 'failed')):
            deployment = self.deployed()
            for status in history:
                deployment.transition('teardown', 1, status)
            report = lifecycle.status(HACKATHON, store=deployment.store, collectors=deployment.collectors(), instances=lambda: ['running', 'running'],
                                      hosts=lambda: [('i-1', 'running', 't'), ('i-2', 'running', 't')])
            self.assertEqual(report['next'], ['pause', 'verify', 'destroy'], history)
            self.host_operation(deployment, 'pause')
            self.host_operation(deployment, 'resume')
            self.assertTrue(deployment.destroy()['teardown'])

    def test_each_authorization_is_for_its_one_action(self):
        deployment = self.deployed()
        result, _ = self.check(deployment, 'pause')
        self.assertEqual(deployment.store.read(result['authorization_id'])[0]['stages'], {'pause': ['plan', 'pause']})
        for operation, stages in (('resume', {'resume': ['plan', 'resume'], 'vpn-journey': ['journey']}), ('verify', {'vpn-journey': ['journey']})):
            deployment = self.deployed()
            if operation == 'resume':
                for host in self.machines.hosts.values():
                    host['State']['Name'] = 'stopped'
            result, actions = self.check(deployment, operation)
            self.assertEqual(deployment.store.read(result['authorization_id'])[0]['stages'], stages, operation)
            with self.assertRaises(chain_gate.GateRefused):                      # nothing destroys or deploys under it
                chain_gate.authorize(deployment.environment, CHAIN, 'teardown', 'plan', actions=actions, config=CONFIG, store=deployment.store,
                                     operation=result['authorization_id'])

    def test_repeated_power_operation_is_refused_before_authorization(self):
        for operation, state, code in (('pause', 'stopped', 'already_paused'), ('resume', 'running', 'already_running')):
            deployment = self.deployed()
            for host in self.machines.hosts.values():
                host['State']['Name'] = state
            with self.assertRaises(lifecycle.LifecycleRefused) as refusal:
                self.check(deployment, operation)
            self.assertEqual(refusal.exception.code, code)


class RepeatVerification(unittest.TestCase):
    def test_a_moved_source_is_dropped_current_sources_are_bound_and_protected_inputs_are_untouched(self):
        source = review_preparation.SOURCE
        review = {'environment': HACKATHON, 'kit_revision': DEPLOY_SHA, 'stages': {'mosip': {'bound_files': [
            {'path': source + 'scripts/operations/net_diagnostic_since_moved.py', 'sha256': '0' * 64, 'private': False},
            {'path': source + 'upstream-lock.json', 'sha256': '0' * 64, 'private': False},
            {'path': review_preparation.BUNDLE + 'contract.json', 'sha256': 'd' * 64, 'private': True}]}}}
        chain_verify.rebind_sources(review, LATER_SHA)
        rows = {row['path']: row['sha256'] for row in review['stages']['mosip']['bound_files']}
        self.assertNotIn(source + 'scripts/operations/net_diagnostic_since_moved.py', rows)
        self.assertEqual(rows[source + 'upstream-lock.json'], hashlib.sha256((KIT / 'upstream-lock.json').read_bytes()).hexdigest())
        self.assertIn(source + 'scripts/operations/profile_verify.py', rows)
        self.assertEqual((rows[review_preparation.BUNDLE + 'contract.json'], review['kit_revision']), ('d' * 64, LATER_SHA))

    def test_the_api_wait_polls_until_ready_and_gives_up_after_its_bound(self):
        record = {'path': '/k/main', 'sha256': 'a' * 64}
        stage = {'bootstrap': {'kubernetes': {'kubectl': {'path': '/k/kubectl'}, 'kubeconfigs': {'main': record}}}}
        for ready_after, expected in ((3, True), (10 ** 6, False)):
            now, phases = [0], []

            class Commands:
                def invoke(self, phase, argv, timeout=None):
                    phases.append(phase)
                    assert argv[-3:] == ['get', '--raw', '/readyz']
                    if len(phases) < ready_after:
                        raise RuntimeError('Reviewed command failed: connection refused')
                    return b'ok'

            def sleep(seconds):
                now[0] += seconds
            with mock.patch.object(chain_verify.reference_runtime, 'read_bound'):
                if expected:
                    chain_verify.wait_for_api(stage, Commands(), clock=lambda: now[0], sleep=sleep)
                    self.assertEqual(phases, ['api-wait-main-1', 'api-wait-main-2', 'api-wait-main-3'])
                else:
                    with self.assertRaisesRegex(ValueError, 'did not become ready'):
                        chain_verify.wait_for_api(stage, Commands(), clock=lambda: now[0], sleep=sleep)
                    self.assertLessEqual(now[0], chain_verify.API_WAIT_SECONDS + chain_verify.API_POLL_SECONDS)
        chain_verify.wait_for_api({}, None)


class Command(Operate):
    def test_the_command_writes_exactly_the_outputs_the_workflow_reads_and_refuses_a_re_run(self):
        import re
        text = (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text()
        wanted = set(re.findall(r'needs\.op_check\.outputs\.(\w+)', text))
        deployment = self.deployed()
        for attempt, expected in (('1', 0), ('2', 2)):
            with tempfile.TemporaryDirectory() as directory:
                event, output = Path(directory, 'event'), Path(directory, 'output')
                event.write_text(json.dumps({'sender': {'login': 'colleague', 'id': SECOND}, 'repository': {'full_name': REPOSITORY}}))
                output.touch()
                run_id = deployment.next_run()
                env = {'GITHUB_RUN_ID': run_id, 'GITHUB_RUN_ATTEMPT': attempt, 'GITHUB_REPOSITORY': REPOSITORY, 'GITHUB_REF': REF, 'GITHUB_SHA': LATER_SHA,
                       'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_ACTOR': 'colleague', 'GITHUB_ACTOR_ID': str(SECOND), 'GITHUB_TRIGGERING_ACTOR': 'colleague',
                       'GITHUB_EVENT_PATH': str(event), 'GITHUB_OUTPUT': str(output)}
                collectors = deployment.collectors()
                with mock.patch.dict(os.environ, env), mock.patch.object(ke, 'load', return_value=CONFIG), mock.patch.object(ke, 'check', return_value=[]), \
                        mock.patch.object(lifecycle.dispatch, 'authorization_store', return_value=deployment.store), \
                        mock.patch.object(deployment_store, '_Collectors', lambda *a: collectors), \
                        mock.patch.object(lifecycle, 'instance_reader', lambda *a: lambda: ['stopped']), \
                        mock.patch('sys.stdout', io.StringIO()), mock.patch('sys.stderr', io.StringIO()) as errors:
                    try:
                        code = lifecycle.main(['operation-check', '--environment', HACKATHON, '--operation', 'resume'])
                    except SystemExit as stopped:
                        code = stopped.code
                self.assertEqual(code, expected, errors.getvalue())
                if expected == 0:
                    self.assertEqual({line.split('=')[0] for line in output.read_text().splitlines()}, wanted)
                else:
                    self.assertIn('Refused (rerun)', errors.getvalue())


if __name__ == '__main__':
    unittest.main()

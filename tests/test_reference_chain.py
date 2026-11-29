import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import reference_chain as rc
import kit_environments as ke

AUTH = 'user-2026-11-15-rehearsal'
GOOD = {'create': 4, 'aws': 0}


class FakeOperator:
    """Records every dispatch; run ids are sequential so handoff composition is visible."""

    def __init__(self, plans=None, outcomes=None):
        self.n = 100
        self.calls = []
        self.plans = plans or {}
        self.outcomes = outcomes or {}
        self.seed_ready = True
        self.sleeps = 0
        self.diagnostics = {}

    def dispatch(self, environment, action, stage, review, recipe):
        self.n += 1
        self.calls.append((self.n, action, stage, review, recipe))
        return self.n

    def wait(self, run):
        return self.outcomes.get(run, 'success')

    def review(self, run):
        return 'r%d' % run

    def failure(self, run):
        return 'boom'

    def plan_summary(self, run):
        return self.plans.get(run, dict(GOOD))

    def diagnostic(self, run):
        return self.diagnostics.get(run, '')

    def ready_for_seed(self, run, minutes):
        return self.seed_ready

    def sleep(self, seconds):
        self.sleeps += 1
        self.seed_ready = True


def chain(folder, operator=None, approve=True, revision='abc', state_path=None):
    operator = operator or FakeOperator()
    state = rc.State(state_path or Path(folder) / 'state.json', 'env', revision)
    built = []
    builders = {name: (lambda name=name: (built.append(name), (Path(folder) / name, 'tpl-' + name))[1]) for name in rc.STAGES}
    return rc.Chain('env', state, operator, builders, lambda stage, summary: approve), operator, state, built


def deploy_all(c, upto):
    for stage in rc.STAGES[:rc.STAGES.index(upto) + 1]:
        c.run_stage(stage, AUTH)


class Ordering(unittest.TestCase):
    def test_a_stage_refuses_to_start_before_the_stages_before_it(self):
        with tempfile.TemporaryDirectory() as folder:
            c, op, state, built = chain(folder)
            for stage in rc.STAGES[1:]:
                with self.assertRaisesRegex(rc.ChainError, 'must come after'):
                    c.run_stage(stage, AUTH)
            self.assertEqual((op.calls, built), ([], []))

    def test_a_stage_cannot_be_deployed_twice_in_one_chain(self):
        with tempfile.TemporaryDirectory() as folder:
            c, *_ = chain(folder)
            c.run_stage('capacity', AUTH)
            with self.assertRaisesRegex(rc.ChainError, 'already deployed'):
                c.run_stage('capacity', AUTH)


class RunIdHandoffs(unittest.TestCase):
    def test_every_handoff_carries_the_deploy_runs_of_the_stages_it_binds_in_documented_order(self):
        with tempfile.TemporaryDirectory() as folder:
            c, op, state, _ = chain(folder)
            deploy_all(c, 'mosip')
            recipes = {(a, s): r for _, a, s, _, r in op.calls if r and r.startswith(('hosts-prepare', 'cluster-handoff'))}
            runs = state.runs
            self.assertEqual(set(runs), set(rc.STAGES))
            self.assertEqual(recipes[('prepare-review', 'hosts')], 'hosts-prepare:%d' % runs['capacity'])
            handoffs = [r for _, a, s, _, r in op.calls if r and r.startswith('cluster-handoff')]
            self.assertEqual(handoffs, ['cluster-handoff:%dx%d' % (runs['hosts'], runs['capacity']),
                                        'cluster-handoff:%dx%d' % (runs['hosts'], runs['capacity']),
                                        'cluster-handoff:%dx%dx%d' % (runs['hosts'], runs['capacity'], runs['rancher']),
                                        'cluster-handoff:%dx%dx%dx%d' % (runs['hosts'], runs['capacity'], runs['rancher'], runs['platform'])])

    def test_the_execution_review_is_made_from_the_plan_run_and_approval_uses_the_authorization(self):
        with tempfile.TemporaryDirectory() as folder:
            c, op, state, _ = chain(folder)
            c.run_stage('capacity', AUTH)
            actions = [(a, r) for _, a, _, _, r in op.calls]
            plan = next(n for n, a, *_ in op.calls if a == 'plan')
            self.assertIn(('prepare-review', 'stage-execution:%d' % plan), actions)
            self.assertIn(('approve-review', AUTH), actions)
            self.assertEqual(actions[-1][0], 'deploy')

    def test_handoff_detail_names_what_is_missing(self):
        with self.assertRaisesRegex(rc.ChainError, 'rancher'):
            rc.handoff_detail('platform', {'hosts': 1, 'capacity': 2})
        with self.assertRaisesRegex(rc.ChainError, 'no cluster handoff'):
            rc.handoff_detail('capacity', {})


class SelectionProfile(unittest.TestCase):
    def selection(self, folder):
        state = rc.State(Path(folder) / 's.json', 'env', 'abc')
        op = FakeOperator()
        built = []
        builders = {n: (lambda n=n: (built.append(n), (Path(folder) / n, 'tpl-' + n))[1]) for n in rc.SELECTION_STAGES}
        return rc.Chain('env', state, op, builders, lambda s, p: True, rc.SELECTION_STAGES), op, state

    def test_selection_chain_has_no_observation_or_rancher_and_binds_hosts_and_capacity_only(self):
        with tempfile.TemporaryDirectory() as folder:
            c, op, state = self.selection(folder)
            for stage in rc.SELECTION_STAGES:
                c.run_stage(stage, AUTH)
            runs = state.runs
            self.assertEqual(set(runs), set(rc.SELECTION_STAGES))
            handoffs = [r for _, _, _, _, r in op.calls if r and r.startswith('cluster-handoff')]
            self.assertEqual(handoffs, ['cluster-handoff:%dx%d' % (runs['hosts'], runs['capacity'])] * 2)
            with self.assertRaisesRegex(rc.ChainError, 'not a stage of this environment'):
                c.run_stage('rancher', AUTH)
            self.assertFalse(op.sleeps)

    def test_selection_order_is_enforced(self):
        with tempfile.TemporaryDirectory() as folder:
            c, op, state = self.selection(folder)
            with self.assertRaisesRegex(rc.ChainError, 'must come after'):
                c.run_stage('platform', AUTH)


class Gates(unittest.TestCase):
    def test_bad_authorization_ids_are_refused_before_anything_is_approved(self):
        for bad in (None, '', 'approved', 'user-2026-11-15', 'USER-2026-11-15-x', 'user-2026-11-15-a b'):
            with tempfile.TemporaryDirectory() as folder:
                c, op, *_ = chain(folder)
                with self.assertRaisesRegex(rc.ChainError, 'authorization'):
                    c.run_stage('capacity', bad)
                self.assertFalse([x for x in op.calls if x[1] in ('approve-review', 'deploy')])

    def test_unapproved_plan_stops_with_no_approval_or_deploy(self):
        with tempfile.TemporaryDirectory() as folder:
            c, op, *_ = chain(folder, approve=False)
            with self.assertRaisesRegex(rc.ChainError, 'not approved'):
                c.run_stage('capacity', AUTH)
            self.assertFalse([x for x in op.calls if x[1] in ('approve-review', 'deploy')])

    def test_plans_that_change_or_delete_or_name_aws_outside_capacity_are_refused(self):
        self.assertEqual(rc.plan_problems('capacity', {'create': 3, 'aws': 3}), [])
        for stage, summary in (('capacity', {'create': 1, 'update': 1}), ('platform', {'create': 1, 'delete': 1}),
                               ('mosip', {'create': 1, 'replace': 1}), ('platform', {'create': 2, 'aws': 1}),
                               ('capacity', {'no-op': 5})):
            self.assertTrue(rc.plan_problems(stage, summary), (stage, summary))

    def test_a_refused_plan_never_reaches_approval(self):
        with tempfile.TemporaryDirectory() as folder:
            op = FakeOperator(plans={102: {'create': 1, 'delete': 2, 'aws': 2}})
            c, op, *_ = chain(folder, operator=op)
            with self.assertRaisesRegex(rc.ChainError, 'plan refused'):
                c.run_stage('capacity', AUTH)
            self.assertFalse([x for x in op.calls if x[1] == 'approve-review'])

    def test_a_failed_run_stops_the_chain_with_its_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            op = FakeOperator(outcomes={101: 'failure'})
            c, op, state, _ = chain(folder, operator=op)
            with self.assertRaisesRegex(rc.ChainError, 'failed \\(run 101\\): boom'):
                c.run_stage('capacity', AUTH)
            self.assertNotIn('capacity', state.runs)
            self.assertEqual(state.data['steps'][-1]['run'], 101)


class StateFile(unittest.TestCase):
    def test_a_state_from_another_commit_or_environment_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 's.json'
            rc.State(path, 'env', 'a' * 40)
            with self.assertRaisesRegex(rc.ChainError, 'started on commit'):
                rc.State(path, 'env', 'b' * 40)
            with self.assertRaisesRegex(rc.ChainError, 'belongs to environment'):
                rc.State(path, 'other', 'a' * 40)

    def test_the_state_resumes_where_a_stopped_chain_left_off(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 's.json'
            c, op, state, _ = chain(folder, state_path=path)
            c.run_stage('capacity', AUTH)
            c2, op2, state2, _ = chain(folder, state_path=path)
            self.assertEqual(state2.runs, state.runs)
            c2.run_stage('hosts', AUTH)
            self.assertEqual(set(state2.runs), {'capacity', 'hosts'})


class Mosip(unittest.TestCase):
    def test_mosip_waits_for_the_schema_seed_window(self):
        with tempfile.TemporaryDirectory() as folder:
            c, op, *_ = chain(folder)
            deploy_all(c, 'platform')
            op.seed_ready = False
            c.run_stage('mosip', AUTH)
            self.assertEqual(op.sleeps, 1)

    def interrupted_first_apply(self, folder, stages=None, text='self.object.status.succeeded is null'):
        c, op, state, _ = chain(folder)
        deploy_all(c, 'platform')
        first = op.n + 5  # handoff, plan, execution, approve, deploy
        op.outcomes[first] = 'failure'
        op.diagnostics[first] = text
        return c, op, state

    def test_an_interrupted_first_apply_resumes_through_mosip_complete_and_recover_with_fresh_plans(self):
        for text in ('timed out after 3600s', 'self.object.status.succeeded is null'):
            with tempfile.TemporaryDirectory() as folder:
                c, op, state = self.interrupted_first_apply(folder, text=text)
                c.run_stage('mosip', AUTH)
                recipes = [r for _, _, _, _, r in op.calls if r]
                self.assertIn('mosip-complete', recipes)
                self.assertEqual(op.calls[-1][1], 'recover')
                self.assertEqual(state.runs['mosip'], op.calls[-1][0])
                self.assertEqual([a for _, a, *_ in op.calls[-5:]], ['prepare-review', 'plan', 'prepare-review', 'approve-review', 'recover'])

    def test_a_selection_profile_replans_the_handoff_review_and_deploys_again(self):
        with tempfile.TemporaryDirectory() as folder:
            c, op, state = SelectionProfile().selection(folder)
            for stage in ('capacity', 'hosts', 'platform'):
                c.run_stage(stage, AUTH)
            first = op.n + 5
            op.outcomes[first] = 'failure'
            op.diagnostics[first] = 'An initializer Job a later tier waits for has not succeeded'
            c.run_stage('mosip', AUTH)
            recipes = [r for _, _, _, _, r in op.calls if r]
            self.assertNotIn('mosip-complete', recipes)
            self.assertEqual([a for _, a, *_ in op.calls[-4:]], ['plan', 'prepare-review', 'approve-review', 'deploy'])
            handoff = next(x for x in op.calls if x[4] and x[4].startswith('cluster-handoff') and x[2] == 'mosip')
            self.assertEqual(op.calls[-4][3], 'r%d' % handoff[0])  # the replan starts from the handoff review
            self.assertEqual(state.runs['mosip'], op.calls[-1][0])

class Resume(unittest.TestCase):
    def test_resume_continues_an_interrupted_apply_in_a_later_invocation(self):
        with tempfile.TemporaryDirectory() as folder:
            state_path = Path(folder) / 's.json'
            c, op, state, _ = chain(folder, state_path=state_path)
            deploy_all(c, 'platform')
            first = op.n + 5
            op.outcomes[first] = 'failure'
            op.diagnostics[first] = 'timed out'
            for k in range(1, rc.MAX_RECOVER_PASSES + 1):
                op.outcomes[op.n + 5 + 5 * k] = 'failure'  # every recovery pass fails too: this invocation stops
            with self.assertRaises(rc.ChainError):
                c.run_stage('mosip', AUTH)
            self.assertNotIn('mosip', rc.State(state_path, 'env', 'abc').runs)
            c2, op2, state2, _ = chain(folder, state_path=state_path)
            op2.n = op.n
            c2.resume_mosip(AUTH)
            self.assertIn('mosip', state2.runs)

    def test_resume_refuses_when_nothing_was_started(self):
        with tempfile.TemporaryDirectory() as folder:
            c, *_ = chain(folder)
            with self.assertRaisesRegex(rc.ChainError, 'no interrupted MOSIP apply'):
                c.resume_mosip(AUTH)


class RecoveryBoundary(unittest.TestCase):
    def failing_first_apply(self, folder):
        c, op, state, _ = chain(folder)
        deploy_all(c, 'platform')
        op.outcomes[op.n + 5] = 'failure'
        return c, op, state

    def test_retries_stop_at_the_pass_limit_and_nothing_is_recorded_as_deployed(self):
        with tempfile.TemporaryDirectory() as folder:
            c, op, state = self.failing_first_apply(folder)
            for k in range(1, rc.MAX_RECOVER_PASSES + 1):
                op.outcomes[op.n + 5 + 5 * k] = 'failure'  # every recovery apply fails too
            with self.assertRaisesRegex(rc.ChainError, 'did not finish within %d recovery passes' % rc.MAX_RECOVER_PASSES):
                c.run_stage('mosip', AUTH)
            applies = [x for x in op.calls if x[1] in ('deploy', 'recover') and x[2] == 'mosip']
            self.assertEqual(len(applies), 1 + rc.MAX_RECOVER_PASSES)
            self.assertNotIn('mosip', state.runs)

    def test_a_recovery_plan_that_updates_replaces_or_deletes_is_never_approved(self):
        for change in ({'update': 1}, {'delete': 1}, {'replace': 1}, {'create': 2, 'aws': 1}):
            with tempfile.TemporaryDirectory() as folder:
                c, op, state = self.failing_first_apply(folder)
                op.plans[op.n + 7] = change  # first apply, mosip-complete, then the recovery pass's plan run
                with self.assertRaisesRegex(rc.ChainError, 'plan refused'):
                    c.run_stage('mosip', AUTH)
                self.assertNotIn(op.calls[-1][1], ('approve-review', 'recover', 'deploy'))  # stopped before approval and apply
                self.assertEqual([x[1] for x in op.calls[-2:]], ['plan', 'prepare-review'])
                self.assertNotIn('mosip', state.runs)


class Verify(unittest.TestCase):
    def deployed(self, folder, plan):
        c, op, state, built = chain(folder)
        deploy_all(c, 'mosip')
        op.plans[op.n + 2] = plan
        return c, op, state

    def test_verify_requires_a_deployed_mosip_stage(self):
        with tempfile.TemporaryDirectory() as folder:
            c, *_ = chain(folder)
            with self.assertRaises(rc.ChainError):
                c.verify(AUTH)

    def test_a_plan_with_any_change_fails_the_no_change_gate_before_approval(self):
        for plan in ({'create': 1}, {'update': 1}, {'delete': 1}, {'replace': 1}):
            with tempfile.TemporaryDirectory() as folder:
                c, op, state = self.deployed(folder, plan)
                with self.assertRaisesRegex(rc.ChainError, 'no-change gate'):
                    c.verify(AUTH)
                self.assertFalse([x for x in op.calls[-3:] if x[1] in ('approve-review', 'verify')])

    def test_a_clean_plan_passes_and_runs_workload_verification(self):
        with tempfile.TemporaryDirectory() as folder:
            c, op, state = self.deployed(folder, {'no-op': 40, 'aws': 0})
            run = c.verify(AUTH)
            self.assertEqual(op.calls[-1][1], 'verify')
            self.assertEqual(state.data['verified']['run'], run)


class Operator(unittest.TestCase):
    def test_plan_summary_counts_actions_and_aws_types(self):
        op = rc.GhOperator('env', 'bucket', 'profile', KIT)
        plan = {'resource_changes': [{'type': 'aws_instance', 'change': {'actions': ['create']}},
                                     {'type': 'helm_release', 'change': {'actions': ['no-op']}},
                                     {'type': 'x', 'change': {'actions': ['delete', 'create']}}]}
        op.s3 = lambda key: json.dumps(plan)
        self.assertEqual(op.plan_summary(1), {'create': 2, 'no-op': 1, 'delete': 1, 'aws': 1})

    def test_s3_keys_are_scoped_to_the_environment_and_run(self):
        self.assertEqual(rc.GhOperator('e1', 'b', 'p', KIT).key(7, 'stage.log'), 'environments/e1/runs/7/stage.log')


class Builders(unittest.TestCase):
    def test_reference_hosts_review_includes_the_admin_ui_virtual_host(self):
        import reference_chain_builders as b
        self.assertIn('admin', b.PUBLIC_LABELS)

    def test_missing_private_inputs_are_named_per_stage(self):
        import reference_chain_builders as b
        with tempfile.TemporaryDirectory() as folder:
            for stage, needed in b.REQUIRED.items():
                self.assertEqual(b.missing_inputs(stage, folder), list(needed))
            (Path(folder) / 'credentials').mkdir()
            (Path(folder) / 'credentials/observation.json').write_text('{}')
            self.assertEqual(b.missing_inputs('observation', folder), [])

    def test_build_refuses_before_generating_anything_when_inputs_are_missing(self):
        import reference_chain_builders as b

        class S: data = {'revision': 'abc'}
        with tempfile.TemporaryDirectory() as folder:
            made = b.Builders('env', KIT, {}, folder, Path(folder) / 'm.json', [], Path(folder) / 'work', None, S(), upload=lambda *a: None)
            with self.assertRaisesRegex(ValueError, 'Missing approved private inputs for hosts'):
                made.build('hosts')
            self.assertFalse((Path(folder) / 'work').exists())

    def test_the_config_holds_no_credentials(self):
        import re
        text = (KIT / 'sandbox-kit.config.json').read_text()
        self.assertNotRegex(text, r'PRIVATE KEY|captcha_secret|secret_key|password|"token"')


class Kubectl(unittest.TestCase):
    def test_only_the_pinned_binary_is_accepted(self):
        import hashlib
        import reference_template as rt
        with tempfile.TemporaryDirectory() as folder:
            record = json.loads((KIT / 'terraform/upstream/kubectl-tool.json').read_text())
            (Path(folder) / 'kubectl').write_bytes(b'not kubectl')
            with self.assertRaises(ValueError):
                rt.kubectl_tool([folder])
            self.assertTrue(record)


class MachineTfvarsGeneration(unittest.TestCase):
    def test_chain_generates_private_tfvars_from_outputs_and_public_key(self):
        config = ke.load()
        environment = next(iter(config['environments']))
        base = config['shared_base']['id']
        outputs = {'contract': {'sensitive': False, 'value': {
            'shared_base_id': base, 'state_key': 'shared/%s/base/terraform.tfstate' % base,
            'resource_handoff': {'shared_base_id': base, 'vpc_id': 'vpc-0123456789abcdef0',
                                 'private_subnet_ids': {'0': 'subnet-0123456789abcdef0'}}}}}
        key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEgC9hsoKEzGQgKN1j4APcxhfkUcwuZKH7vWFxnR/j2x test-key'
        with tempfile.TemporaryDirectory() as folder:
            path = rc.generate_machine_tfvars(environment, config, outputs, '0', key, folder)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            made = json.loads(path.read_text())
            self.assertEqual(made['configuration']['environment_id'], environment)
            self.assertEqual(made['foundation']['ssh_public_key'], key)
            with self.assertRaisesRegex(rc.ChainError, 'could not generate'):
                rc.generate_machine_tfvars(environment, config, outputs, '0', key, folder)


if __name__ == '__main__':
    unittest.main()

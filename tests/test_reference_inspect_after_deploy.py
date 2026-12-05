"""A reference stage's post-apply inspection reads the cluster and nothing else, in the directory its deploy just used.

Regression for run 45007385892 (sandboxkit): `obs_apply` deployed the Observation stage (Rancher and Keycloak running), then failed at
`Inspect live cluster resources against the saved plan` with exit code 1. The chain runs `reference_stages.py --action inspect` with the
same `--work` directory as the deploy and the same saved first-install plan. For a reference cluster stage that ran the whole stage
machinery again: `InitializationRecord.restore()` refuses a command directory that already holds the record ("Use a fresh command
directory"), every command phase receipt (`observation-preflight-show.json`) already exists, and, in a fresh directory, the reapply guard
refuses the saved first-install plan because it creates the initializer owners. The existing runner test replaced `initialize_stage` with a
stub, so none of this was ever exercised.

REAL: reference_stages.run_stages, reference_runtime.Commands (receipts), reference_first_run.initialize_stage and InitializationRecord,
reference_initialization.run_initialization, reference_bootstrap.assert_bootstrap_reapply. SIMULATED: terraform (the plan object runs
`true` through the real command runner), the protected initialization record store (a dict behind the same `aws s3api` argument shapes),
the cluster adapter, and `profile_snapshot.snapshot` (recorded, not run). Not proven: a live cluster inspection."""
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import reference_first_run as rfr
import reference_runtime
import reference_stages
import kit_environments as ke

ENV = ke.reference()['id']
KEYCLOAK = 'module.reference[0].module.observation.helm_release.keycloak'
FIRST_INSTALL = {'variables': {'reference': {'value': {'stage': 'observation'}}},
                 'resource_changes': [{'address': KEYCLOAK, 'mode': 'managed', 'type': 'helm_release',
                                       'change': {'actions': ['create'], 'before': None, 'after': {'name': 'keycloak', 'namespace': 'keycloak', 'version': '1'}}}]}


class Plan:
    """A saved plan whose terraform calls go through the real command runner (so receipts and phase names are real)."""
    def __init__(self, commands, root, review):
        self.commands, self.root, self.review = commands, root, review

    def verify_binary(self, phase):
        self.commands.invoke(phase + '-show', ['true'])
        return FIRST_INSTALL

    def apply(self, phase):
        self.verify_binary(phase)
        self.commands.invoke(phase, ['true'])


class Adapter:
    """The first-run adapter reads the cluster through collectors, whose receipts are `collect-1`, `collect-2`, ... in the work directory."""
    generation = 'a' * 64
    version = 'v1'

    def __init__(self, commands):
        self.commands = commands

    def prove_fresh(self):
        self.commands.invoke(reference_runtime.next_read_phase(self.commands, 'collect'), ['true'])
        return True

    def verify(self):
        return b'{"status": "verified", "applied_version": "v1"}'


class Records:
    """The protected initialization record store behind `aws s3api get-object / put-object`."""
    def __init__(self):
        self.stored = None

    def __call__(self, argv, **kwargs):
        if 'get-object' in argv:
            if self.stored is None:
                return subprocess.CompletedProcess(argv, 1, b'', b'An error occurred (NoSuchKey)')
            Path(argv[argv.index('get-object') + 1]).write_bytes(self.stored)
            return subprocess.CompletedProcess(argv, 0, json.dumps({'ETag': '"e1"'}).encode(), b'')
        self.stored = Path(argv[argv.index('--body') + 1]).read_bytes()
        return subprocess.CompletedProcess(argv, 0, json.dumps({'ETag': '"e2"'}).encode(), b'')


class Case(unittest.TestCase):
    def setUp(self):
        # `reference_stages.main()` configures the process-wide masking switch from the lab configuration (allow_sensitive_debug_logs: true); a test must not
        # leave it on for the tests that follow.
        import credential_redaction
        self.addCleanup(credential_redaction.set_sensitive_debug, False)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.records = Records()
        guard = mock.patch.dict(os.environ, {'KIT_OPERATION_GUARD': 'environment/' + ENV})
        guard.start()
        self.addCleanup(guard.stop)
        self.snapshots = []
        def snapshot(review, commands, plan, cluster='main'):
            # the real snapshot reads through `KubernetesCollector`, one `collect-<n>` receipt per kubectl call
            commands.invoke(reference_runtime.next_read_phase(commands, 'collect'), ['true'])
            self.snapshots.append((plan, cluster))
            return {'ok': True}
        snap = mock.patch('profile_snapshot.snapshot', snapshot)
        snap.start()
        self.addCleanup(snap.stop)

    def commands(self, name):
        deadline = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=2)).isoformat()
        return reference_runtime.Commands(self.root / name, deadline, ENV, run=lambda argv, **kw: subprocess.CompletedProcess(argv, 0, b'', b''))

    def review(self):
        return {'approved': True, 'authorization_id': 'chain', 'capacity_apply_allowed': False, 'bound_files': [],
                'bootstrap': {'kubernetes': {'kubectl': {}, 'kubeconfigs': {'main': {}, 'observ': {}}}}}

    def execute(self, action, directory, stage='observation', **kw):
        factory = lambda commands, name, generation: rfr.InitializationRecord(commands, name, generation, run=self.records)
        return reference_stages.run_stages(action, {stage: self.review()}, self.commands(directory), lambda c, root, r: Plan(c, root, r),
                                           lambda commands, name, review: Adapter(commands), factory, **kw)


class InspectAfterDeploy(Case):
    def test_the_deploy_this_models_succeeds_and_publishes_its_initialization_record(self):
        result = self.execute('deploy', 'commands')
        self.assertTrue(result['initialization_executed'])
        self.assertIsNotNone(self.records.stored)
        self.assertTrue((self.root / 'commands/observation-preflight-show.json').exists())      # the receipts the inspection would collide with

    def test_an_inspection_in_its_own_directory_reads_the_cluster_and_does_not_touch_the_plan_the_record_or_the_deploys_receipts(self):
        self.execute('deploy', 'commands')
        before = self.records.stored
        receipts = {p.name: p.read_bytes() for p in (self.root / 'commands').iterdir()}
        self.assertIn('collect-1.json', receipts)                                      # the deploy's own collector receipt
        result = self.execute('inspect', 'inspection')
        self.assertEqual(self.snapshots, [(None, 'observ')])
        self.assertEqual((result['initialization_executed'], result['capacity_applied'], result['runtime_accepted']), (False, False, False))
        self.assertEqual(result['plan_comparison'], 'not_performed_for_the_reference_profile')
        self.assertEqual(self.records.stored, before)                                  # the record is read-only here
        self.assertEqual({p.name: p.read_bytes() for p in (self.root / 'commands').iterdir()}, receipts)
        self.assertTrue((self.root / 'inspection/collect-1.json').exists())

    def test_the_same_directory_as_the_deploy_would_collide_on_the_receipts_which_is_why_the_workflow_uses_its_own(self):
        self.execute('deploy', 'commands')
        with self.assertRaises(FileExistsError):
            self.execute('inspect', 'commands')

    def test_the_inspection_runs_no_terraform_not_even_to_show_the_plan(self):
        self.execute('deploy', 'commands')
        commands = self.commands('commands2')
        seen = []
        commands.invoke = lambda phase, argv, **kw: seen.append(phase)
        factory = lambda c, name, generation: rfr.InitializationRecord(c, name, generation, run=self.records)
        reference_stages.run_stages('inspect', {'observation': self.review()}, commands, lambda c, r, rv: Plan(c, r, rv), lambda commands, name, review: Adapter(commands), factory)
        self.assertTrue(all(phase.startswith('collect-') for phase in seen), seen)       # cluster reads only: no terraform show, no record check

    def test_each_reference_cluster_stage_inspects_its_own_cluster(self):
        for stage, cluster in (('observation', 'observ'), ('platform', 'main'), ('mosip', 'main')):
            with self.subTest(stage):
                self.snapshots.clear()
                self.execute('inspect', 'inspect-' + stage, stage=stage)
                self.assertEqual(self.snapshots, [(None, cluster)])

    def test_the_stage_still_has_to_follow_dependency_order_and_an_unsupported_action_is_still_refused(self):
        with self.assertRaises(ValueError):
            self.execute('nonsense', 'bad')
        with self.assertRaises(ValueError):
            reference_stages.run_stages('inspect', {'mosip': self.review(), 'observation': self.review()}, self.commands('order'),
                                        lambda c, r, rv: Plan(c, r, rv), lambda commands, name, review: Adapter(commands), lambda *a: object())

    def test_the_workflow_inspects_in_a_directory_of_its_own_and_hands_the_two_outputs_to_the_directory_the_later_steps_read(self):
        import shutil
        if not shutil.which('ruby'):
            self.skipTest('ruby is needed to read the workflow')
        data = json.loads(subprocess.run(['ruby', '-ryaml', '-rjson', '-e', 'puts JSON.dump(YAML.load_file(ARGV[0]))',
                                          str(KIT / '.github/workflows/sandbox-kit-chain-cluster-apply.yml')], capture_output=True, text=True, check=True).stdout)
        steps = {step['name']: step.get('run', '') for step in data['jobs']['apply']['steps'] if step.get('name')}
        inspect = next(text for name, text in steps.items() if name.startswith('Inspect live cluster'))
        deploy = next(text for name, text in steps.items() if name.startswith('Initialize the backend and run the guarded deploy'))
        inspect_work = inspect.split('--action inspect')[1].split('--work')[1].split()[0]
        deploy_work = deploy.split('reference_stages.py')[1].split('--work')[1].split()[0]
        self.assertNotEqual(inspect_work, deploy_work)
        self.assertTrue(inspect_work.strip('"').endswith('/inspection'))
        self.assertIn('cp ', inspect)
        for name in ('cluster-snapshot.json', 'cluster-inspection.json'):
            self.assertIn('inspection/' + name, inspect)
        later = steps['Retain the plan-bound cluster inspection']
        self.assertIn('--work "$RUNNER_TEMP/reference-logs/commands"', later)          # still reads the files from `commands`

    def test_a_snapshot_failure_is_a_failure_and_never_reported_as_a_passed_inspection(self):
        def broken(review, commands, plan, cluster='main'):
            raise ValueError('cluster unreachable')
        with mock.patch('profile_snapshot.snapshot', broken), self.assertRaisesRegex(ValueError, 'cluster unreachable'):
            self.execute('inspect', 'commands')


class Refusals(Case):
    """The checks the skipped plan machinery made, kept: the approved authorized non-capacity review and every bound digest."""
    def test_a_review_that_is_not_the_approved_authorized_non_capacity_stage_is_refused_before_any_cluster_read(self):
        cases = {'unapproved': {'approved': False}, 'approval_missing': {'approved': None}, 'no authorization': {'authorization_id': ''},
                 'capacity may apply': {'capacity_apply_allowed': True}, 'capacity flag absent': {'capacity_apply_allowed': None}}
        for label, change in cases.items():
            with self.subTest(label):
                self.snapshots.clear()
                review = {**self.review(), **change}
                if change.get('capacity_apply_allowed', 0) is None:
                    del review['capacity_apply_allowed']
                if change.get('approved', 0) is None:
                    del review['approved']
                with self.assertRaisesRegex(ValueError, 'Reviewed non-capacity stage required'):
                    reference_stages.run_stages('inspect', {'observation': review}, self.commands('r-' + label.replace(' ', '-')))
                self.assertEqual(self.snapshots, [])

    def test_every_bound_file_must_still_match_its_digest_not_only_the_kubeconfig_and_kubectl(self):
        import hashlib
        bound = self.root / 'bound.txt'
        bound.write_text('reviewed')
        bound.chmod(0o600)
        row = {'path': str(bound), 'sha256': hashlib.sha256(b'reviewed').hexdigest(), 'private': True}
        review = {**self.review(), 'bound_files': [row]}
        reference_stages.run_stages('inspect', {'observation': review}, self.commands('ok'))
        self.assertEqual(self.snapshots, [(None, 'observ')])
        self.snapshots.clear()
        bound.write_text('changed after review')
        with self.assertRaisesRegex(ValueError, 'Input changed after review'):
            reference_stages.run_stages('inspect', {'observation': review}, self.commands('changed'))
        bound.unlink()
        with self.assertRaisesRegex(ValueError, 'regular file'):
            reference_stages.run_stages('inspect', {'observation': review}, self.commands('missing'))
        self.assertEqual(self.snapshots, [])

    def test_the_command_runner_still_refuses_an_expired_review_and_a_lost_environment_guard(self):
        deadline = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)).isoformat()
        with self.assertRaisesRegex(ValueError, 'deadline'):
            reference_runtime.Commands(self.root / 'expired', deadline, ENV)
        with mock.patch.dict(os.environ, {'KIT_OPERATION_GUARD': 'environment/other'}):
            with self.assertRaisesRegex(ValueError, 'operation guard'):
                self.commands('guard')


class RealSnapshot(unittest.TestCase):
    """The real snapshot and collector, with kubectl itself replaced by a recorder: which cluster is read, what the command line and result say."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        guard = mock.patch.dict(os.environ, {'KIT_OPERATION_GUARD': 'environment/' + ENV})
        guard.start()
        self.addCleanup(guard.stop)
        self.calls = []
        self.bundle = self.root / 'bundle'
        self.bundle.mkdir(mode=0o700)
        for name, mode in (('kubectl', 0o700), ('main.kubeconfig', 0o600), ('observ.kubeconfig', 0o600)):
            (self.bundle / name).write_text('stand-in ' + name)
            (self.bundle / name).chmod(mode)

    def row(self, name, private):
        import hashlib
        return {'path': str(self.bundle / name), 'sha256': hashlib.sha256((self.bundle / name).read_bytes()).hexdigest(), 'private': private}

    def review(self):
        rows = {'kubectl': self.row('kubectl', False), 'main': self.row('main.kubeconfig', True), 'observ': self.row('observ.kubeconfig', True)}
        return {'approved': True, 'authorization_id': 'chain', 'capacity_apply_allowed': False,
                'bound_files': list(rows.values()),
                'bootstrap': {'kubernetes': {'kubectl': {'path': rows['kubectl']['path'], 'sha256': rows['kubectl']['sha256']},
                                             'kubeconfigs': {c: {'path': rows[c]['path'], 'sha256': rows[c]['sha256']} for c in ('main', 'observ')}}}}

    def commands(self, name='work'):
        deadline = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=2)).isoformat()

        def run(argv, **kw):
            self.calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, b'{"items": []}', b'')
        return reference_runtime.Commands(self.root / name, deadline, ENV, run=run)

    def test_each_stage_reads_only_its_own_clusters_kubeconfig_with_the_reviewed_kubectl(self):
        for stage, own, other in (('observation', 'observ', 'main'), ('platform', 'main', 'observ'), ('mosip', 'main', 'observ')):
            with self.subTest(stage):
                self.calls.clear()
                result = reference_stages.run_stages('inspect', {stage: self.review()}, self.commands('w-' + stage))
                self.assertTrue(self.calls)
                for argv in self.calls:
                    self.assertEqual(argv[0], str(self.bundle / 'kubectl'))
                    self.assertIn('--kubeconfig=' + str(self.bundle / (own + '.kubeconfig')), argv)
                    self.assertNotIn('--kubeconfig=' + str(self.bundle / (other + '.kubeconfig')), argv)
                    self.assertTrue(set(argv[2:5]) & {'get'} or 'get' in argv)                      # reads only
                    self.assertFalse({'apply', 'delete', 'patch', 'create', 'replace', 'exec'} & set(argv))
                self.assertTrue((self.root / ('w-' + stage) / 'cluster-snapshot.json').is_file())
                self.assertTrue((self.root / ('w-' + stage) / 'cluster-inspection.json').is_file())
                self.assertEqual(result['plan_comparison'], 'not_performed_for_the_reference_profile')

    def test_the_result_says_the_comparison_was_not_performed_and_claims_no_verification_acceptance_or_initialization(self):
        result = reference_stages.run_stages('inspect', {'observation': self.review()}, self.commands())
        self.assertEqual(result['plan_comparison'], 'not_performed_for_the_reference_profile')
        self.assertEqual((result['initialization_executed'], result['capacity_applied'], result['runtime_accepted']), (False, False, False))
        self.assertNotIn('workload_verification', result)                               # verification is a different action, run later by the chain
        inspection = json.loads((self.root / 'work/cluster-inspection.json').read_text())
        self.assertNotIn('plan_comparison', inspection)                                 # and the written summary carries no fabricated comparison

    def test_a_tampered_kubeconfig_or_kubectl_is_refused_before_anything_is_read(self):
        for name in ('kubectl', 'observ.kubeconfig'):
            with self.subTest(name):
                self.setUp()
                review = self.review()
                (self.bundle / name).write_text('tampered')
                (self.bundle / name).chmod(0o700 if name == 'kubectl' else 0o600)
                with self.assertRaisesRegex(ValueError, 'Input changed after review'):
                    reference_stages.run_stages('inspect', {'observation': review}, self.commands())
                self.assertEqual(self.calls, [])

    def test_the_entry_point_checks_the_review_digest_and_source_revision_before_it_reads_the_cluster(self):
        review = {'environment': ENV, 'kit_revision': 'abc123', 'expires_at': (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=2)).isoformat(),
                  'stages': {'observation': self.review()}}
        path = self.root / 'inspect-stage.json'
        raw = (json.dumps(review) + '\n').encode()
        path.write_bytes(raw)
        path.chmod(0o600)
        import hashlib
        good = hashlib.sha256(raw).hexdigest()

        def invoke(sha, revision='abc123', out=None):
            argv = ['reference_stages.py', '--action', 'inspect', '--review', str(path), '--review-sha256', sha, '--work', str(self.root / 'main-work')]
            real = reference_runtime.Commands.__init__

            def with_recorder(commands, work, expires, environment, run=reference_runtime.graceful_run, now=None):
                real(commands, work, expires, environment, run=lambda a, **kw: self.calls.append(a) or subprocess.CompletedProcess(a, 0, b'{"items": []}', b''))
            with mock.patch.object(sys, 'argv', argv), mock.patch('subprocess.check_output', return_value=revision + '\n'), \
                    mock.patch.object(reference_runtime.Commands, '__init__', with_recorder), mock.patch.object(reference_stages, 'Commands', reference_runtime.Commands):
                return reference_stages.main()
        with self.assertRaisesRegex(ValueError, 'Input changed after review'):
            invoke('0' * 64)
        with self.assertRaisesRegex(ValueError, 'different source revision'):
            invoke(good, revision='def456')
        self.assertEqual(self.calls, [])
        from io import StringIO
        out = StringIO()
        with mock.patch('sys.stdout', out):
            invoke(good)
        printed = json.loads(out.getvalue().strip().splitlines()[-1])
        self.assertEqual(printed['plan_comparison'], 'not_performed_for_the_reference_profile')
        self.assertTrue(self.calls)


class Wiring(unittest.TestCase):
    """The later evidence stays separate and mandatory: the snapshot never stands in for verification or the journeys."""
    @classmethod
    def setUpClass(cls):
        import shutil
        if not shutil.which('ruby'):
            raise unittest.SkipTest('ruby is needed to read the workflows')
        load = lambda name: json.loads(subprocess.run(['ruby', '-ryaml', '-rjson', '-e', 'puts JSON.dump(YAML.load_file(ARGV[0]))', str(KIT / '.github/workflows' / name)],
                                                      capture_output=True, text=True, check=True).stdout)
        cls.orchestrator = load('sandbox-kit-orchestrator.yml')['jobs']
        cls.apply = load('sandbox-kit-chain-cluster-apply.yml')['jobs']['apply']

    def test_verification_pause_resume_and_the_journey_still_require_a_successful_verify_job(self):
        self.assertIn('mosip_final', self.orchestrator['verify']['needs'])
        for job in ('pause_review', 'vpn_journey'):
            self.assertIn("needs.verify.result == 'success'", self.orchestrator[job]['if'], job)
        self.assertIn('verify', self.orchestrator['vpn_journey']['needs'])

    def test_a_failed_inspection_fails_the_apply_job_it_is_not_optional_and_the_summary_step_is_the_only_optional_one(self):
        steps = {step['name']: step for step in self.apply['steps'] if step.get('name')}
        inspect = next(step for name, step in steps.items() if name.startswith('Inspect live cluster'))
        self.assertNotIn('continue-on-error', inspect)
        self.assertEqual(inspect.get('if'), 'inputs.stage != \'rancher\'')
        retain = steps['Retain the plan-bound cluster inspection']
        self.assertNotIn('continue-on-error', retain)

    def test_the_summary_says_not_performed_instead_of_printing_empty_comparison_counts(self):
        steps = {step['name']: step for step in self.apply['steps'] if step.get('name')}
        code = next(step['run'] for name, step in steps.items() if name.startswith('Summarize actual cluster inventory'))
        code = code.split("python3 - <<'PY'\n", 1)[1].split('\nPY', 1)[0]
        code = '\n'.join(line[10:] if line.startswith(' ' * 10) else line for line in code.splitlines())
        commands = self.root_for_summary = Path(tempfile.mkdtemp()) / 'reference-logs/commands'
        commands.mkdir(parents=True)
        (commands / 'cluster-snapshot.json').write_text(json.dumps({'namespaces': ['keycloak'], 'helm_releases': [], 'pods_total': 3, 'not_ready_pods': [],
                                                                    'secrets': [], 'volumes': {'storage_classes': []}}))
        (commands / 'cluster-inspection.json').write_text(json.dumps({'nodes': 1}))
        summary = commands.parent.parent / 'summary.md'
        env = {**os.environ, 'RUNNER_TEMP': str(commands.parent.parent), 'GITHUB_STEP_SUMMARY': str(summary)}
        subprocess.run([sys.executable, '-c', code], env=env, check=True)
        text = summary.read_text()
        self.assertIn('Plan comparison: not performed for the reference profile', text)
        self.assertNotIn('None', text)
        self.assertNotIn('0 untracked', text)


if __name__ == '__main__':
    unittest.main()

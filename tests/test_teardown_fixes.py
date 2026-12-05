"""Three defects of the existing teardown: the guard cleanup refused a teardown apply whose job had another name, a teardown with nothing left to delete was refused,
and a layer that never wrote state stopped the teardown before it destroyed anything.

REAL: the workflow files, guard_reconcile.reconcile_same_run, reference_stages.plan_stage and run_stages, both capacity disposal plan classes with their source
binding, the disposal policy and the survivor audit.
SIMULATED: Terraform (the empty destroy plan has the shape Terraform 1.16.0 produced offline: complete, not errored, no resource_changes) and AWS."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
for folder in ('tests', 'scripts/operations', 'scripts/implementation'):
    sys.path.insert(0, str(KIT / folder))

import guard_reconcile
import kit_environments as ke
import reference_stages
import workflow_graph

WORKFLOWS = KIT / '.github/workflows'
CONFIG = ke.load()
RDI, HACKATHON = ke.reference(CONFIG)['id'], 'hackathon-small'


class ClosingJob(unittest.TestCase):
    """Guard cleanup before a teardown apply allows only the closing job to be running; its name is the caller's job id."""
    @classmethod
    def setUpClass(cls):
        cls.jobs = workflow_graph.load(WORKFLOWS / 'sandbox-kit-orchestrator.yml')['jobs']
        cls.apply = (WORKFLOWS / 'sandbox-kit-chain-capacity-apply.yml').read_text()
        cls.callers = {name: job['with'].get('closing_job', 'teardown_apply') for name, job in cls.jobs.items()
                       if job.get('uses', '').endswith('capacity-apply.yml') and job['with'].get('mode') == 'teardown'}

    def reconcile(self, caller, closing):
        now = dt.datetime.now(dt.timezone.utc)
        run = {'id': 5, 'path': guard_reconcile.ORCHESTRATOR, 'run_started_at': now.isoformat(), 'repository': {'full_name': CONFIG['github']['repository']}}
        jobs = [{'name': caller + ' / apply', 'status': 'in_progress'}, {'name': 'teardown_plan / plan', 'status': 'completed'}]
        return guard_reconcile.reconcile_same_run(run, jobs, CONFIG['github']['repository'], 5, closing, HACKATHON, lambda key: None, None, now)

    def test_every_teardown_apply_names_its_own_job(self):
        self.assertGreaterEqual(len(self.callers), 2)
        self.assertEqual(self.callers, {name: name for name in self.callers})
        self.assertIn('--own-job-prefix "${CLOSING_JOB:-teardown_apply}"', self.apply)
        self.assertIn('CLOSING_JOB: ${{ inputs.closing_job }}', self.apply)

    def test_the_cleanup_accepts_each_named_closing_job_and_refused_the_other_ones_under_the_old_fixed_name(self):
        for caller, closing in self.callers.items():
            self.assertEqual(self.reconcile(caller, closing)['released'], [])
        for caller in set(self.callers) - {'teardown_apply'}:
            with self.assertRaises(ValueError):
                self.reconcile(caller, 'teardown_apply')


class ClosingPlan(unittest.TestCase):
    """A guard an earlier job kept (it left a state lock) must not stop the same run's teardown from planning."""
    @classmethod
    def setUpClass(cls):
        cls.jobs = workflow_graph.load(WORKFLOWS / 'sandbox-kit-orchestrator.yml')['jobs']
        cls.plan = workflow_graph.load(WORKFLOWS / 'sandbox-kit-chain-capacity-plan.yml')
        cls.callers = {name: job['with'].get('closing_job', 'teardown_plan') for name, job in cls.jobs.items()
                       if job.get('uses', '').endswith('capacity-plan.yml') and job['with'].get('mode') == 'teardown'}

    def test_the_plan_job_reconciles_before_its_guarded_plan_and_only_for_a_teardown(self):
        steps = self.plan['jobs']['plan']['steps']
        runs = [step.get('run', '') for step in steps]
        reconcile = next(n for n, run in enumerate(runs) if 'guard_reconcile.py' in run)
        self.assertLess(reconcile, next(n for n, run in enumerate(runs) if 'with_guard.py' in run))
        self.assertEqual((steps[reconcile]['if'], steps[reconcile]['env']), ("env.MODE == 'teardown'", {'GH_TOKEN': '${{ github.token }}'}))
        self.assertIn('--same-run --own-job-prefix "${CLOSING_JOB:-teardown_plan}"', runs[reconcile])
        self.assertEqual((self.plan['permissions']['actions'], self.plan['jobs']['plan']['env']['CLOSING_JOB']), ('read', '${{ inputs.closing_job }}'))
        for path in WORKFLOWS.glob('sandbox-kit-orchestrator*.yml'):       # a caller that grants less could not start the workflow at all
            if 'capacity-plan.yml' in path.read_text():
                self.assertEqual(workflow_graph.load(path)['permissions']['actions'], 'read', path.name)

    def test_each_teardown_plan_names_its_own_job_and_releases_the_kept_guard_with_its_lock(self):
        self.assertEqual(set(self.callers), {'teardown_plan', 'end_teardown_plan'})
        self.assertEqual(self.callers, {name: name for name in self.callers})
        names, now = ke.identifiers(HACKATHON), dt.datetime.now(dt.timezone.utc)
        lock_key = names['state_prefix'] + '/platform/terraform.tfstate.tflock'
        stamp = lambda minutes: (now - dt.timedelta(minutes=minutes)).isoformat()
        for caller in self.callers:
            store = {names['guard_key']: json.dumps({'run_id': '5', 'repository': CONFIG['github']['repository'], 'terraform_who': 'runner@host', 'runner_name': 'r1'}),
                     lock_key: json.dumps({'ID': 'l', 'Who': 'runner@host', 'Path': 'bucket/' + lock_key[:-len('.tflock')], 'Created': stamp(20)})}
            run = {'id': 5, 'path': guard_reconcile.ORCHESTRATOR, 'run_started_at': stamp(60), 'repository': {'full_name': CONFIG['github']['repository']}}
            jobs = [{'name': 'platform_apply / apply', 'status': 'completed', 'runner_name': 'r1', 'runner_group_name': 'GitHub Actions',
                     'started_at': stamp(30), 'completed_at': stamp(10)}, {'name': caller + ' / plan', 'status': 'in_progress'}]
            released = guard_reconcile.reconcile_same_run(
                run, jobs, CONFIG['github']['repository'], 5, caller, HACKATHON,
                lambda key: {'body': store[key], 'etag': key, 'modified': now - dt.timedelta(minutes=25)} if key in store else None,
                lambda key, etag: store.pop(key), now)
            self.assertEqual(([row['key'] for row in released['released']], store), ([lock_key, names['guard_key']], {}), caller)


class Commands:
    """Terraform and AWS for an environment whose machines are already gone."""
    def __init__(self, environment, work, plan, survivors=()):
        self.environment, self.work, self.plan, self.survivors, self.calls = environment, work, plan, list(survivors), []

    def invoke(self, phase, argv, timeout=None, **kwargs):
        self.calls.append(phase)
        if argv[0] == 'terraform' and 'plan' in argv:
            output = Path(next(a for a in argv if a.startswith('-out='))[5:])
            output.write_bytes(b'empty-plan')
            output.chmod(0o600)
            return b''
        if argv[0] == 'terraform' and 'show' in argv:
            return json.dumps(self.plan).encode()
        if argv[0] == 'aws':
            reservations = [{'Instances': [{'InstanceId': i, 'State': {'Name': 'running'}, 'Tags': []} for i in self.survivors]}]
            return json.dumps({'Reservations': reservations if 'describe-instances' in argv else [], 'Volumes': [], 'NatGateways': []}).encode()
        return b''


class DisposalCase(unittest.TestCase):
    """A private work folder and a real capacity-only teardown review."""
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        os.chmod(self.root, 0o700)

    def private(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        path.chmod(0o600)
        return str(path), hashlib.sha256(data).hexdigest()

    def teardown_review(self, environment, **edit):
        tfvars, digest = self.private('machines.tfvars.json', json.dumps({'configuration': {'environment_id': environment}}).encode())
        sources = [p for folder in ('terraform/layers/machines', 'terraform/modules/foundation-hosts', 'terraform/modules/foundation-storage',
                                    'terraform/modules/host-contract', 'terraform/modules/environment-contract', 'terraform/modules/kit-environments',
                                    'terraform/modules/public-entry')
                   for p in (KIT / folder).glob('*.tf')]
        sources += list((KIT / 'terraform/profiles/hackathon').glob('*.json')) + list((KIT / 'scripts').rglob('*.py'))
        sources += [KIT / name for name in ('upstream-lock.json', 'terraform/layers/machines/.terraform.lock.hcl', 'sandbox-kit.config.json',
                                            'terraform/profiles/instance-types.json', 'terraform/profiles/profiles.json',
                                            '.github/workflows/sandbox-kit-reference-stages.yml')]
        bound = [{'path': str(p), 'sha256': hashlib.sha256(p.read_bytes()).hexdigest(), 'private': False} for p in sources]
        review = {'disposal': True, 'capacity_only': True, 'approved': False, 'capacity_apply_allowed': False, 'retained_addresses': [], 'tfvars_path': tfvars,
                  'tfvars_sha256': digest, 'bound_files': bound + [{'path': tfvars, 'sha256': digest, 'private': True}]}
        review.update(edit)
        return review

    def empty_plan(self, environment, **edit):
        plan = {'format_version': '1.2', 'errored': False, 'complete': True, 'applyable': False, 'variables': {'configuration': {'value': {'environment_id': environment}}}}
        plan.update(edit)
        return plan

    def destroy(self, environment, commands, review):
        planned = reference_stages.plan_stage('capacity', review, commands, 'prepared')['capacity']
        self.assertEqual((planned['already_disposed'], planned['allowed_addresses']), (True, []))
        planned.update(approved=True, authorization_id='chain-1', capacity_apply_allowed=True)
        return reference_stages.run_stages('destroy', {'capacity': planned}, commands)

class AlreadyDisposed(DisposalCase):
    def test_both_profiles_plan_apply_and_audit_an_empty_disposal(self):
        for environment in (HACKATHON, RDI):
            with self.subTest(environment=environment):
                commands = Commands(environment, self.root, self.empty_plan(environment))
                result = self.destroy(environment, commands, self.teardown_review(environment))
                self.assertEqual((result['capacity_disposed'], result['survivors']['complete']), (True, True))
                self.assertIn('capacity-destroy', commands.calls)

    def test_a_survivor_still_fails_the_destroy(self):
        commands = Commands(HACKATHON, self.root, self.empty_plan(HACKATHON), survivors=['i-left'])
        with self.assertRaisesRegex(ValueError, 'survivor'):
            self.destroy(HACKATHON, commands, self.teardown_review(HACKATHON))

    def test_an_empty_plan_is_still_refused_outside_a_capacity_only_teardown_or_when_incomplete(self):
        for environment in (HACKATHON, RDI):
            for review_edit, plan_edit in (({'capacity_only': False}, {}), ({'disposal': False}, {}), ({}, {'errored': True}), ({}, {'complete': False})):
                with self.subTest(environment=environment, review=review_edit, plan=plan_edit):
                    commands = Commands(environment, self.root, self.empty_plan(environment, resource_changes=[], **plan_edit))
                    with self.assertRaises((ValueError, KeyError)):
                        reference_stages.plan_stage('capacity', self.teardown_review(environment, **review_edit), commands, 'prepared')
                    for name in ('prepared.tfplan', 'prepared-plan.json'):
                        (self.root / name).unlink(missing_ok=True)

    def test_a_forged_marker_cannot_apply_a_plan_that_still_deletes_something(self):
        row = {'address': 'x', 'mode': 'managed', 'type': 'aws_instance', 'change': {'actions': ['delete'], 'before': {}}}
        commands = Commands(HACKATHON, self.root, self.empty_plan(HACKATHON, resource_changes=[row]))
        review = self.teardown_review(HACKATHON, approved=True, authorization_id='chain-1', capacity_apply_allowed=True, already_disposed=True, allowed_addresses=[])
        review['plan_path'], review['plan_sha256'] = self.private('p.tfplan', b'empty-plan')
        review['plan_json_path'], review['plan_json_sha256'] = self.private('p.json', json.dumps(commands.plan).encode())
        with self.assertRaises(ValueError):
            reference_stages.run_stages('destroy', {'capacity': review}, commands)
        self.assertNotIn('capacity-destroy', commands.calls)


class LayerWithoutState(DisposalCase):
    """A first deployment that failed before the platform or MOSIP stage wrote any state. `terraform state list` exits 1 there (reproduced with Terraform 1.16.0)."""
    class Missing(Commands):
        def __init__(self, *args, objects=(), listing_fails=False, **kwargs):
            super().__init__(*args, **kwargs)
            self.objects, self.listing_fails = list(objects), listing_fails

        def invoke(self, phase, argv, timeout=None, **kwargs):
            if argv[0] == 'terraform' and 'list' in argv and not argv[1].endswith('/machines'):
                raise RuntimeError('Reviewed command failed: No state file was found!')
            if 'list-objects-v2' in argv:
                if self.listing_fails:
                    raise RuntimeError('Reviewed command failed: AccessDenied')
                prefix = argv[argv.index('--prefix') + 1]
                return json.dumps({'Contents': [{'Key': k} for k in self.objects if k.startswith(prefix)]}).encode()
            return super().invoke(phase, argv, timeout, **kwargs)

    def test_the_machines_are_still_destroyed_when_the_upper_layers_never_wrote_state(self):
        for environment in (HACKATHON, RDI):
            with self.subTest(environment=environment):
                commands = self.Missing(environment, self.root, self.empty_plan(environment))
                result = self.destroy(environment, commands, self.teardown_review(environment))
                self.assertEqual((result['capacity_disposed'], result['survivors']['complete']), (True, True))
                for path in self.root.glob('p*'):
                    path.unlink()

    def test_a_failed_listing_of_existing_or_unreadable_state_still_stops_before_anything_is_destroyed(self):
        state = ke.identifiers(HACKATHON, CONFIG)['state_prefix'] + '/mosip/terraform.tfstate'
        for edit in ({'objects': [state]}, {'listing_fails': True}):
            with self.subTest(edit=edit):
                commands = self.Missing(HACKATHON, self.root, self.empty_plan(HACKATHON), **edit)
                with self.assertRaises(RuntimeError):
                    self.destroy(HACKATHON, commands, self.teardown_review(HACKATHON))
                self.assertNotIn('capacity-destroy', commands.calls)
                for path in self.root.glob('p*'):
                    path.unlink()


if __name__ == '__main__':
    unittest.main()

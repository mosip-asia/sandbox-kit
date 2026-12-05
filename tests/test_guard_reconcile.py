"""A retained guard is released only for a completed owner run, exactly once."""
import datetime
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
from guard_reconcile import lock_is_this_guards, ORCHESTRATOR, RETAINED, WORKFLOW, active_other_jobs, fetch_jobs, reconcile, reconcile_same_run, when
from kit_environments import identifiers, reference

REFERENCE = reference()['id']

GUARD = identifiers(REFERENCE)['guard_key']

UTC = datetime.timezone.utc
LOCK = 'environments/' + REFERENCE + '/mosip/terraform.tfstate.tflock'


class GuardReconcile(unittest.TestCase):
    def test_parses_fractional_and_whole_second_iso_timestamps(self):
        self.assertEqual(when('2026-11-10T22:55:37.7+00:00'),
                         datetime.datetime(2026, 11, 10, 22, 55, 37, 700000, tzinfo=UTC))
        self.assertEqual(when('2026-11-10T22:55:37+00:00'),
                         datetime.datetime(2026, 11, 10, 22, 55, 37, tzinfo=UTC))

    def fixture(self):
        run = {'id': 42918277418, 'status': 'completed', 'path': WORKFLOW, 'repository': {'full_name': 'org/kit'},
               'run_started_at': '2026-11-10T22:40:00Z', 'updated_at': '2026-11-11T00:20:00Z'}
        lock = {'ID': 'lock-id', 'Who': 'runner@runnervm', 'Created': '2026-11-10T22:55:37.7Z',
                'Path': 'bucket/environments/' + REFERENCE + '/mosip/terraform.tfstate'}
        guard_body = json.dumps({'run_id': '42918277418', 'repository': 'org/kit', 'terraform_who': 'runner@runnervm', 'runner_name': 'GitHub Actions 7'})
        store = {GUARD: {'etag': '"g"', 'modified': datetime.datetime(2026, 11, 10, 22, 51, tzinfo=UTC), 'body': guard_body},
                 LOCK: {'etag': '"l"', 'modified': datetime.datetime(2026, 11, 10, 22, 55, tzinfo=UTC), 'body': json.dumps(lock)}}
        self.deleted = []
        return run, store, lock

    HOSTED_JOBS = [{'name': 'mosip_apply / apply', 'status': 'completed', 'runner_name': 'GitHub Actions 7', 'runner_group_name': 'GitHub Actions',
                    'started_at': '2026-11-10T22:41:00Z', 'completed_at': '2026-11-10T23:10:00Z'}]

    def call(self, run, store, log='...\n' + RETAINED + '\n', stage='mosip', current=1, environment=REFERENCE, jobs=None):
        return reconcile(stage, run, 'org/kit', current, log, store.get, lambda key, etag: self.deleted.append((key, etag)), environment,
                         self.HOSTED_JOBS if jobs is None else jobs)

    def test_releases_the_owner_runs_lock_then_guard(self):
        run, store, _ = self.fixture()
        result = self.call(run, store)
        self.assertEqual(self.deleted, [(LOCK, '"l"'), (GUARD, '"g"')])
        self.assertEqual(result['released'][0]['lock_id'], 'lock-id')

    def test_guard_without_layer_lock_is_released_alone(self):
        run, store, _ = self.fixture(); del store[LOCK]
        self.call(run, store)
        self.assertEqual(self.deleted, [(GUARD, '"g"')])

    def test_refuses_active_foreign_or_unproven_owners(self):
        cases = {
            'active': lambda run, store, lock: run.update(status='in_progress'),
            'other-workflow': lambda run, store, lock: run.update(path='.github/workflows/other.yml'),
            'other-repo': lambda run, store, lock: run.update(repository={'full_name': 'x/y'}),
            'own-run': lambda run, store, lock: run.update(id=1),
            'later-guard': lambda run, store, lock: store[GUARD].update(modified=datetime.datetime(2026, 11, 11, 3, tzinfo=UTC)),
            'no-guard': lambda run, store, lock: store.pop(GUARD),
            'old-lock': lambda run, store, lock: store[LOCK].update(body=json.dumps(dict(lock, Created='2026-11-09T01:00:00Z'))),
            'local-lock': lambda run, store, lock: store[LOCK].update(body=json.dumps(dict(lock, Who='someone@laptop'))),
            'other-state': lambda run, store, lock: store[LOCK].update(body=json.dumps(dict(lock, Path='bucket/environments/' + REFERENCE + '/platform/terraform.tfstate'))),
        }
        for name, change in cases.items():
            run, store, lock = self.fixture(); change(run, store, lock)
            with self.subTest(name), self.assertRaises(ValueError):
                self.call(run, store, current=1 if name != 'own-run' else 1)
            self.assertEqual(self.deleted, [])
        run, store, _ = self.fixture()
        with self.assertRaises(ValueError): self.call(run, store, log='Guard released: environment/' + REFERENCE)
        self.assertEqual(self.deleted, [])


    def test_another_registered_environment_uses_its_own_keys(self):
        guard = identifiers('hackathon-small')['guard_key']
        lock_key = 'environments/hackathon-small/mosip/terraform.tfstate.tflock'
        run, store, lock = self.fixture()
        store = {guard: dict(store[GUARD]), lock_key: dict(store[LOCK], body=json.dumps(dict(
            lock, Path='bucket/environments/hackathon-small/mosip/terraform.tfstate')))}
        self.call(run, store, environment='hackathon-small')
        self.assertEqual(self.deleted, [(lock_key, '"l"'), (guard, '"g"')])
        self.assertNotIn(REFERENCE, json.dumps(self.deleted))

    def test_the_wrong_environments_objects_are_never_touched(self):
        run, store, _ = self.fixture()
        with self.assertRaises(ValueError):  # the guard of another environment is absent
            self.call(run, store, environment='hackathon-small')
        with self.assertRaisesRegex(ValueError, 'not declared'):
            self.call(run, store, environment='unregistered')
        self.assertEqual(self.deleted, [])

    def test_cli_requires_the_registered_account_bucket_and_repository(self):
        import guard_reconcile
        from unittest.mock import patch
        from kit_environments import operation_scope
        scope = operation_scope(REFERENCE)
        base = ['guard_reconcile.py', '--environment', REFERENCE, '--bucket', scope['bucket'], '--account', scope['account'],
                '--repository', scope['repository'], '--current-run', '1', '--owner-run', '2', '--stage', 'mosip', '--output', 'out.json']
        for flag, bad in [('--bucket', 'other-bucket'), ('--account', '111122223333'), ('--repository', 'x/y'), ('--environment', 'unregistered')]:
            argv = list(base); argv[argv.index(flag) + 1] = bad
            with self.subTest(flag), patch.object(sys, 'argv', argv), patch.object(guard_reconcile.subprocess, 'run') as run:
                with self.assertRaises(SystemExit):
                    guard_reconcile.main()
                run.assert_not_called()


class SameRunReconcile(unittest.TestCase):
    """A job of the orchestrator run that was cancelled mid-apply; the closing teardown job clears what it left."""
    NOW = datetime.datetime(2026, 11, 21, 12, 0, tzinfo=UTC)
    STATE = identifiers(REFERENCE)['state_prefix']

    def fixture(self):
        run = {'id': 77, 'path': ORCHESTRATOR, 'repository': {'full_name': 'org/kit'}, 'run_started_at': '2026-11-21T10:00:00Z'}
        jobs = [{'name': 'platform_apply / apply', 'status': 'completed', 'runner_name': 'GitHub Actions 3', 'runner_group_name': 'GitHub Actions',
                 'started_at': '2026-11-21T10:20:00Z', 'completed_at': '2026-11-21T10:31:00Z'},
                {'name': 'teardown_apply / apply', 'status': 'in_progress', 'runner_name': 'GitHub Actions 9', 'runner_group_name': 'GitHub Actions',
                 'started_at': '2026-11-21T11:00:00Z'}]
        lock_key = self.STATE + '/platform/terraform.tfstate.tflock'
        lock = {'ID': 'id', 'Who': 'runner@vm', 'Created': '2026-11-21T10:30:00Z', 'Path': 'b/' + self.STATE + '/platform/terraform.tfstate'}
        store = {GUARD: {'etag': '"g"', 'modified': datetime.datetime(2026, 11, 21, 10, 29, tzinfo=UTC),
                         'body': json.dumps({'owner': 'x', 'run_id': '77', 'repository': 'org/kit', 'terraform_who': 'runner@vm',
                                            'runner_name': 'GitHub Actions 3'})},
                 lock_key: {'etag': '"l"', 'modified': datetime.datetime(2026, 11, 21, 10, 30, tzinfo=UTC), 'body': json.dumps(lock)}}
        self.deleted = []
        return run, jobs, store, lock_key

    def call(self, run, jobs, store, **kw):
        return reconcile_same_run(run, jobs, kw.get('repository', 'org/kit'), kw.get('current', 77), 'teardown_apply',
                                  kw.get('environment', REFERENCE), store.get, lambda key, etag: self.deleted.append((key, etag)), self.NOW)

    def test_releases_the_lock_then_the_guard_when_only_the_closing_job_is_running(self):
        run, jobs, store, lock_key = self.fixture()
        result = self.call(run, jobs, store)
        self.assertEqual(self.deleted, [(lock_key, '"l"'), (GUARD, '"g"')])
        self.assertEqual([r['key'] for r in result['released']], [lock_key, GUARD])

    def test_another_job_still_running_means_the_guard_is_not_stale(self):
        run, jobs, store, _ = self.fixture()
        jobs.append({'name': 'mosip_apply / apply', 'status': 'in_progress'})
        with self.assertRaises(ValueError):
            self.call(run, jobs, store)
        self.assertEqual(self.deleted, [])

    def test_a_guard_naming_another_run_or_no_run_or_another_repository_is_never_touched(self):
        for body in ({'run_id': '78', 'repository': 'org/kit', 'terraform_who': 'runner@vm', 'runner_name': 'GitHub Actions 3'}, {'owner': 'x'}, {'run_id': '77', 'repository': 'org/other', 'terraform_who': 'runner@vm', 'runner_name': 'GitHub Actions 3'}):
            run, jobs, store, _ = self.fixture()
            store[GUARD]['body'] = json.dumps(body)
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.call(run, jobs, store)
            self.assertEqual(self.deleted, [])

    def test_a_guard_older_than_the_run_or_in_the_future_is_refused(self):
        for when_written in (datetime.datetime(2026, 11, 21, 9, 0, tzinfo=UTC), datetime.datetime(2026, 11, 21, 13, 0, tzinfo=UTC)):
            run, jobs, store, _ = self.fixture()
            store[GUARD]['modified'] = when_written
            with self.assertRaises(ValueError):
                self.call(run, jobs, store)
            self.assertEqual(self.deleted, [])

    def test_a_terraform_lock_not_taken_by_this_runs_runner_is_refused_and_nothing_is_deleted(self):
        for edit in ({'Who': 'person@laptop'}, {'Created': '2026-11-21T08:00:00Z'}, {'Path': 'b/' + STATE_OTHER}):
            run, jobs, store, lock_key = self.fixture()
            body = json.loads(store[lock_key]['body'])
            body.update(edit)
            store[lock_key]['body'] = json.dumps(body)
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                self.call(run, jobs, store)
            self.assertEqual(self.deleted, [])

    def test_only_this_orchestrator_run_may_use_it_and_no_guard_means_nothing_to_release(self):
        run, jobs, store, _ = self.fixture()
        for edit in ({'path': WORKFLOW}, {'id': 76}, {'repository': {'full_name': 'org/other'}}):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                self.call(dict(run, **edit), jobs, store)
        self.assertEqual(self.call(run, jobs, {}), {'owner_run': 77, 'released': []})
        self.assertEqual(self.deleted, [])

    def test_a_foreign_runner_lock_created_in_the_same_window_is_refused_and_never_deleted(self):
        # Same `runner@` prefix, same state, created inside this run's window: only the recorded identity can tell it apart.
        run, jobs, store, lock_key = self.fixture()
        body = json.loads(store[lock_key]['body'])
        body.update(Who='runner@another-vm', Created='2026-11-21T10:30:05Z')
        store[lock_key]['body'] = json.dumps(body)
        with self.assertRaises(ValueError) as caught:
            self.call(run, jobs, store)
        self.assertIn('different runner', str(caught.exception))
        self.assertEqual(self.deleted, [])

    def test_two_jobs_on_one_runner_name_or_none_make_the_lock_owner_ambiguous_and_nothing_is_deleted(self):
        run, jobs, store, lock_key = self.fixture()
        twin = dict(jobs[0], name='hosts_apply / apply')                         # a second job with the same runner (and so the same Who)
        with self.assertRaises(ValueError) as caught:
            self.call(run, jobs + [twin], store)
        self.assertIn('ambiguous', str(caught.exception))
        self.assertEqual(self.deleted, [])
        with self.assertRaises(ValueError) as caught:
            self.call(run, [jobs[1]], store)                                      # no job of the run ran on the guard's runner
        self.assertIn('ambiguous', str(caught.exception))
        self.assertEqual(self.deleted, [])

    def test_a_lock_with_the_same_who_created_outside_the_holder_jobs_own_window_is_refused(self):
        for created in ('2026-11-21T10:10:00Z', '2026-11-21T10:40:00Z', '2026-11-21T11:30:00Z'):    # before it began, after it ended, later
            run, jobs, store, lock_key = self.fixture()
            store[lock_key]['body'] = json.dumps(dict(json.loads(store[lock_key]['body']), Created=created))
            with self.subTest(created=created), self.assertRaises(ValueError):
                self.call(run, jobs, store)
            self.assertEqual(self.deleted, [])

    def test_a_self_hosted_or_unfinished_or_closing_holder_job_is_refused(self):
        for edit in ({'runner_group_name': 'Default'}, {'runner_group_name': None}, {'status': 'in_progress'}, {'completed_at': None},
                     {'started_at': None}):
            run, jobs, store, _ = self.fixture()
            jobs[0].update(edit)
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                self.call(run, jobs, store)
            self.assertEqual(self.deleted, [])
        run, jobs, store, _ = self.fixture()
        store[GUARD]['body'] = json.dumps({'run_id': '77', 'repository': 'org/kit', 'terraform_who': 'runner@vm', 'runner_name': 'GitHub Actions 9'})
        with self.assertRaises(ValueError):                                       # the guard names the closing job's own runner
            self.call(run, jobs, store)
        self.assertEqual(self.deleted, [])

    def test_a_guard_that_does_not_record_the_terraform_identity_cannot_prove_a_lock_and_is_left_alone(self):
        run, jobs, store, lock_key = self.fixture()
        store[GUARD]['body'] = json.dumps({'run_id': '77', 'repository': 'org/kit', 'terraform_who': 'runner@vm'})   # a guard without the runner
        with self.assertRaises(ValueError) as caught:
            self.call(run, jobs, store)
        self.assertIn('cannot be proven', str(caught.exception))
        self.assertEqual(self.deleted, [])
        # With no lock there is nothing ambiguous: the old-style guard is still released by the run proof alone.
        del store[lock_key]
        self.call(run, jobs, store)
        self.assertEqual(self.deleted, [(GUARD, '"g"')])

    def test_the_other_run_path_also_needs_the_exact_identity_and_a_guard_naming_the_owner(self):
        for edit in ({'terraform_who': 'runner@other'}, {'run_id': '1'}, {'repository': 'x/y'}, {'runner_name': 'GitHub Actions 99'}, {'runner_name': None}):
            with self.subTest(edit=edit):
                other = GuardReconcile()
                run, store, lock = other.fixture()
                store[GUARD]['body'] = json.dumps(dict(json.loads(store[GUARD]['body']), **edit))
                with self.assertRaises(ValueError):
                    other.call(run, store)
                self.assertEqual(other.deleted, [])

    def test_an_active_job_beyond_the_first_page_of_jobs_is_found(self):
        run, _, store, _ = self.fixture()
        page1 = {'total_count': 103, 'jobs': [{'name': 'job%d' % i, 'status': 'completed'} for i in range(100)]}
        page2 = {'total_count': 103, 'jobs': [{'name': 'mosip_apply / apply', 'status': 'in_progress'},
                                              {'name': 'teardown_apply / apply', 'status': 'in_progress'},
                                              {'name': 'inventory / inventory', 'status': 'queued'}]}
        asked = []

        def call(argv):
            asked.append(argv[2])
            return json.dumps(page1 if argv[2].endswith('&page=1') else page2)
        jobs = fetch_jobs(call, 'org/kit', 77)
        self.assertEqual((len(jobs), len(asked)), (103, 2))
        with self.assertRaises(ValueError):
            self.call(run, jobs, store)
        self.assertEqual(self.deleted, [])

    def test_an_incomplete_or_malformed_jobs_listing_fails_closed(self):
        full = {'total_count': 150, 'jobs': [{'name': 'j', 'status': 'completed'}] * 100}
        pages = iter([full, {'total_count': 150, 'jobs': []}])
        with self.assertRaises(ValueError):
            fetch_jobs(lambda argv: json.dumps(next(pages)), 'org/kit', 77)
        for bad in ({'jobs': []}, {'total_count': 'x', 'jobs': []}, {'total_count': 1, 'jobs': 'x'}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                fetch_jobs(lambda argv: json.dumps(bad), 'org/kit', 77)
        changing = iter([{'total_count': 101, 'jobs': [{}] * 100}, {'total_count': 102, 'jobs': [{}]}])
        with self.assertRaises(ValueError):
            fetch_jobs(lambda argv: json.dumps(next(changing)), 'org/kit', 77)

    def test_only_jobs_that_may_still_have_a_process_count_as_active(self):
        jobs = [{'name': 'a', 'status': 'completed'}, {'name': 'teardown_apply / apply', 'status': 'in_progress'},
                {'name': 'inventory / inventory', 'status': 'queued', 'runner_id': None},     # waiting on needs
                {'name': 'b', 'status': 'queued', 'runner_id': 7},                            # a runner is already assigned
                {'name': 'c', 'status': 'in_progress'}]
        self.assertEqual(active_other_jobs(jobs, 'teardown_apply'), ['b', 'c'])

    def test_a_hand_dispatched_teardown_skips_the_step_instead_of_failing(self):
        source = (Path(__file__).resolve().parents[1] / 'scripts/operations/guard_reconcile.py').read_text()
        self.assertIn("run.get('path') != ORCHESTRATOR", source)
        self.assertIn("'skipped': 'not an orchestrator run'", source)

    def test_the_proof_itself_refuses_an_unfinished_or_closing_holder_job(self):
        info = {'Who': 'runner@vm', 'Created': '2026-11-21T10:30:00Z', 'Path': 'b/' + self.STATE + '/platform/terraform.tfstate'}
        guard = {'terraform_who': 'runner@vm', 'runner_name': 'GitHub Actions 3'}
        key = self.STATE + '/platform/terraform.tfstate.tflock'
        job = {'name': 'platform_apply / apply', 'status': 'completed', 'runner_name': 'GitHub Actions 3', 'runner_group_name': 'GitHub Actions',
               'started_at': '2026-11-21T10:20:00Z', 'completed_at': '2026-11-21T10:31:00Z'}
        lock_is_this_guards(info, guard, key, [job])                               # the complete case passes
        for edit in ({'status': 'in_progress'}, {'status': 'queued'}):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                lock_is_this_guards(info, guard, key, [dict(job, **edit)])
        with self.assertRaises(ValueError):
            lock_is_this_guards(info, guard, key, [job], own_prefix='platform_apply')

    def test_the_other_run_path_also_reads_the_owner_runs_complete_job_list(self):
        source = (Path(__file__).resolve().parents[1] / 'scripts/operations/guard_reconcile.py').read_text()
        self.assertIn('jobs = fetch_jobs(call, a.repository, a.owner_run)', source)
        self.assertIn('a.environment, jobs)', source)

    def test_the_command_line_reads_every_page_of_jobs(self):
        source = (Path(__file__).resolve().parents[1] / 'scripts/operations/guard_reconcile.py').read_text()
        self.assertIn('fetch_jobs(call, a.repository, a.current_run)', source)
        self.assertNotIn('per_page=100\']))[\'jobs\']', source)

    def test_the_wrapper_and_the_workflow_wire_it_into_teardown_only(self):
        apply = (Path(__file__).resolve().parents[1] / '.github/workflows/sandbox-kit-chain-capacity-apply.yml').read_text()
        self.assertIn('guard_reconcile.py', apply)
        self.assertIn('--same-run', apply)
        step = apply[apply.index('earlier job of this run'):apply.index('Initialize the backends')]
        self.assertIn("if: env.MODE == 'teardown'", step)
        self.assertLess(apply.index('guard_reconcile.py'), apply.index('with_guard.py'))


STATE_OTHER = 'environments/other/platform/terraform.tfstate'


if __name__ == '__main__':
    unittest.main()
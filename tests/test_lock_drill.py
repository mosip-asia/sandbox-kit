"""The drill leaves exactly the objects the real reconciliation must refuse or release, and proves neither without them."""
import datetime
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import guard_reconcile as gr
import lock_drill as ld
from kit_environments import identifiers

UTC = datetime.timezone.utc
ENV = 'hackathon-small'
GUARD, LOCK, STATE = ld.keys(ENV)
RUN, REPO = 777000111, 'org/kit'


class Store:
    """An S3 stand-in with conditional create and delete."""
    def __init__(self, now=None):
        self.objects, self.n, self.now = {}, 0, now
        self.deleted = []

    def put(self, key, body):
        assert key not in self.objects, 'if-none-match'
        self.n += 1
        self.objects[key] = {'etag': '"e%d"' % self.n, 'body': body, 'modified': self.now or datetime.datetime.now(UTC)}

    def objects_fn(self, key):
        return self.objects.get(key)

    def delete(self, key, etag):
        assert self.objects[key]['etag'] == etag, 'if-match'
        del self.objects[key]
        self.deleted.append(key)


def guard_body(who, runner='GitHub Actions 11'):
    return json.dumps({'owner': 'x', 'run_id': str(RUN), 'repository': REPO, 'terraform_who': who, 'runner_name': runner})


def jobs(now, extra=()):
    start, end = (now - datetime.timedelta(minutes=3)).strftime('%Y-%m-%dT%H:%M:%SZ'), (now + datetime.timedelta(seconds=30)).strftime('%Y-%m-%dT%H:%M:%SZ')
    hold = {'name': 'drill_hold / drill', 'status': 'completed', 'runner_name': 'GitHub Actions 11', 'runner_group_name': 'GitHub Actions',
            'started_at': start, 'completed_at': end}
    return [hold] + list(extra)


class Drill(unittest.TestCase):
    def setUp(self):
        self.now = datetime.datetime.now(UTC)

    def run_record(self):
        return {'id': RUN, 'path': gr.ORCHESTRATOR, 'repository': {'full_name': REPO},
                'run_started_at': (self.now - datetime.timedelta(minutes=10)).strftime('%Y-%m-%dT%H:%M:%SZ')}

    def left_by_hold(self, who):
        """Exactly what the hold phase leaves: the retained guard and the lock the drill plants."""
        store = Store(self.now)
        store.put(GUARD, guard_body(who))
        store.put(LOCK, json.dumps(ld.lock_body(who, 'bucket', STATE, self.now)))
        return store

    def reconcile(self, store):
        return gr.reconcile_same_run(self.run_record(), jobs(self.now), REPO, RUN, 'drill_check', ENV, store.objects_fn, store.delete, self.now + datetime.timedelta(seconds=5))

    def test_the_planted_lock_has_the_shape_the_backend_writes_and_names_the_layers_state(self):
        body = ld.lock_body('u@h', 'bucket', STATE, self.now)
        self.assertEqual(sorted(body), ['Created', 'ID', 'Info', 'Operation', 'Path', 'Version', 'Who'])
        self.assertEqual(body['Path'], 'bucket/' + STATE)
        self.assertTrue(LOCK.endswith('.tflock') and LOCK[:-len('.tflock')] == STATE)
        self.assertEqual((GUARD, ld.identifiers(ENV)['state_prefix']), (identifiers(ENV)['guard_key'], 'environments/' + ENV))

    def test_a_lock_taken_by_another_machine_is_refused_and_nothing_is_deleted(self):
        store = self.left_by_hold(ld.FOREIGN_WHO)
        # The guard holder recorded its own identity; the lock's Who differs, as in the drill's foreign phase.
        store.objects[GUARD]['body'] = guard_body('runner@own-host')
        with self.assertRaises(ValueError) as caught:
            self.reconcile(store)
        self.assertIn('different runner', str(caught.exception))
        self.assertEqual(store.deleted, [])
        self.assertEqual(sorted(store.objects), sorted([GUARD, LOCK]))

    def test_a_lock_the_guard_holders_own_job_took_is_released_with_the_guard_in_that_order(self):
        store = self.left_by_hold('runner@own-host')
        result = self.reconcile(store)
        self.assertEqual(store.deleted, [LOCK, GUARD])
        self.assertEqual(sorted(r['key'] for r in result['released']), sorted([GUARD, LOCK]))
        self.assertEqual(store.objects, {})

    def test_ambiguity_still_refuses_with_the_drill_objects_in_place(self):
        store = self.left_by_hold('runner@own-host')
        twin = dict(jobs(self.now)[0], name='another_job / x')
        for case, job_list in (('two jobs on one runner', jobs(self.now, [twin])), ('no job on that runner', [dict(jobs(self.now)[0], runner_name='GitHub Actions 99')])):
            with self.subTest(case), self.assertRaises(ValueError):
                gr.reconcile_same_run(self.run_record(), job_list, REPO, RUN, 'drill_check', ENV, store.objects_fn, store.delete, self.now + datetime.timedelta(seconds=5))
            self.assertEqual(store.deleted, [])

    def check_args(self, expect, expected_lock_id=None):
        return mock.Mock(environment=ENV, bucket='bucket', account='111', repository=REPO, current_run=RUN, expect=expect, own_job_prefix='drill_check',
                         expected_lock_id=expected_lock_id)

    def drive_check(self, store, expect, reconcile_rc, stderr='', released=None, mutate=None, expected='planted'):
        """Run ld.check against the store, with the real reconcile replaced by a recorded outcome."""
        etags = lambda key: None if key not in store.objects else {'ETag': store.objects[key]['etag']}

        self.reconcile_ran = False

        def fake_reconcile(args, output):
            self.reconcile_ran = True
            if mutate:
                mutate(store)
            if released is not None:
                Path(output).write_text(json.dumps({'released': released}))
                for key in [r['key'] for r in released]:
                    store.objects.pop(key, None)
            return mock.Mock(returncode=reconcile_rc, stderr=stderr)

        def fake_aws(*parts, check=True):
            if parts[:2] == ('s3', 'cp'):
                key = parts[2].split('/', 3)[3]
                return mock.Mock(stdout=store.objects[key]['body'], returncode=0)
            if parts[:2] == ('s3api', 'delete-object'):
                key, etag = parts[parts.index('--key') + 1], parts[parts.index('--if-match') + 1]
                store.delete(key, etag)
                return mock.Mock(returncode=0)
            raise AssertionError(parts)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {'RUNNER_TEMP': tmp}), \
                mock.patch.object(ld, 'head', side_effect=lambda b, a, key: etags(key)), mock.patch.object(ld, 'run_reconcile', fake_reconcile), \
                mock.patch.object(ld, 'aws', fake_aws), mock.patch('sys.stdout', new_callable=io.StringIO) as out:
            planted = json.loads(store.objects[LOCK]['body'])['ID'] if LOCK in store.objects else 'missing'
            ld.check(self.check_args(expect, planted if expected == 'planted' else expected))
            return out.getvalue()

    def test_the_refusal_check_passes_only_on_the_right_refusal_and_then_removes_only_its_own_objects(self):
        store = self.left_by_hold(ld.FOREIGN_WHO)
        out = self.drive_check(store, 'refused', 1, stderr='ValueError: A Terraform lock was taken by a different runner than the guard holder')
        self.assertIn('PROVED refusal', out)
        self.assertEqual(sorted(store.deleted), sorted([GUARD, LOCK]))

    def test_the_refusal_check_fails_when_reconcile_accepts_refuses_for_another_reason_or_changes_an_object(self):
        cases = {
            'accepted': dict(reconcile_rc=0),
            'wrong reason': dict(reconcile_rc=1, stderr='ValueError: Another job of this run is still in progress'),
            'changed an object': dict(reconcile_rc=1, stderr='different runner', mutate=lambda s: s.objects[LOCK].update(etag='"changed"')),
            'deleted an object': dict(reconcile_rc=1, stderr='different runner', mutate=lambda s: s.objects.pop(LOCK)),
        }
        for name, kwargs in cases.items():
            with self.subTest(name), self.assertRaises(SystemExit):
                self.drive_check(self.left_by_hold(ld.FOREIGN_WHO), 'refused', **kwargs)

    def test_the_refusal_check_will_not_clean_up_a_lock_the_drill_did_not_plant(self):
        store = self.left_by_hold('someone@else')
        with self.assertRaises(SystemExit):
            self.drive_check(store, 'refused', 1, stderr='different runner')
        self.assertEqual(store.deleted, [])

    def test_the_release_check_passes_only_when_exactly_the_lock_and_the_guard_were_released_and_are_gone(self):
        own = self.left_by_hold('runner@own-host')
        planted = json.loads(own.objects[LOCK]['body'])['ID']
        both = [{'key': LOCK, 'lock_id': planted}, {'key': GUARD}]
        out = self.drive_check(own, 'released', 0, released=both)
        self.assertIn('PROVED release', out)
        for name, kwargs in {'refused': dict(reconcile_rc=1, stderr='boom'), 'guard only': dict(reconcile_rc=0, released=[{'key': GUARD}]),
                             'extra key': dict(reconcile_rc=0, released=both + [{'key': 'other'}]),
                             'another lock released': dict(reconcile_rc=0, released=[{'key': LOCK, 'lock_id': 'someone-elses'}, {'key': GUARD}])}.items():
            with self.subTest(name), self.assertRaises(SystemExit):
                self.drive_check(self.left_by_hold('runner@own-host'), 'released', **kwargs)

    def test_a_missing_hold_result_fails_the_check_before_reconcile_runs(self):
        store = Store()
        with self.assertRaises(SystemExit):
            self.drive_check(store, 'released', 0, released=[])

    def run_cleanup(self, store, lock_ids):
        def fake_aws(*parts, check=True):
            if parts[:2] == ('s3', 'cp'):
                return mock.Mock(stdout=store.objects[parts[2].split('/', 3)[3]]['body'], returncode=0)
            key, etag = parts[parts.index('--key') + 1], parts[parts.index('--if-match') + 1]
            store.delete(key, etag)
            return mock.Mock(returncode=0)
        args = mock.Mock(environment=ENV, bucket='bucket', account='111', repository=REPO, current_run=RUN, lock_ids=lock_ids)
        with mock.patch.object(ld, 'head', side_effect=lambda b, a, key: None if key not in store.objects else {'ETag': store.objects[key]['etag']}), \
                mock.patch.object(ld, 'aws', fake_aws), mock.patch('sys.stdout', new_callable=io.StringIO):
            ld.cleanup(args)

    def test_cleanup_removes_only_the_exact_lock_ids_the_drill_reported_and_this_runs_guard(self):
        store = self.left_by_hold(ld.FOREIGN_WHO)
        store.objects[GUARD]['body'] = guard_body('runner@own-host')
        planted = json.loads(store.objects[LOCK]['body'])['ID']
        self.run_cleanup(store, 'other-id,' + planted)
        self.assertEqual(store.objects, {})

    def test_cleanup_leaves_a_lock_with_another_id_even_when_its_who_is_the_drills(self):
        store = self.left_by_hold(ld.FOREIGN_WHO)                    # same marker identity, but not an ID the drill reported
        store.objects[GUARD]['body'] = guard_body('runner@own-host')
        for ids in ('', '00000000-0000-0000-0000-000000000000'):
            with self.subTest(ids), self.assertRaises(SystemExit):
                self.run_cleanup(store, ids)
            self.assertEqual(store.deleted, [])                       # neither the lock nor the guard was removed

    def test_cleanup_leaves_another_runs_guard_alone(self):
        other = Store(self.now)
        other.put(GUARD, json.dumps({'run_id': '1', 'repository': REPO}))
        with self.assertRaises(SystemExit):
            self.run_cleanup(other, 'x')
        self.assertEqual(other.deleted, [])

    def test_a_check_for_a_lock_other_than_the_planted_one_touches_nothing(self):
        store = self.left_by_hold(ld.FOREIGN_WHO)
        with self.assertRaises(SystemExit):
            self.drive_check(store, 'refused', 1, stderr='different runner', expected='not-the-planted-id')
        self.assertFalse(self.reconcile_ran)                          # refused before the real reconcile could act on it
        with self.assertRaises(SystemExit):
            self.drive_check(store, 'refused', 1, stderr='different runner', expected='')
        self.assertFalse(self.reconcile_ran)
        self.assertEqual(store.deleted, [])

    def test_the_refusal_cleanup_will_not_take_a_guard_another_run_wrote(self):
        store = self.left_by_hold(ld.FOREIGN_WHO)
        store.objects[GUARD]['body'] = json.dumps({'run_id': '1', 'repository': REPO, 'terraform_who': 'x@y', 'runner_name': 'r'})
        with self.assertRaises(SystemExit):
            self.drive_check(store, 'refused', 1, stderr='different runner')
        self.assertEqual(store.deleted, [])

    def test_the_hold_leaves_a_process_in_the_command_group_and_only_on_an_idle_environment(self):
        puts = []
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {'RUNNER_TEMP': tmp}), \
                mock.patch.object(ld, 'aws', side_effect=lambda *parts, check=True: puts.append(parts)), mock.patch('subprocess.Popen') as popen, \
                mock.patch('sys.stdout', new_callable=io.StringIO):
            ld.plant_and_stay(mock.Mock(environment=ENV, bucket='bucket', account='111', kind='own', current_run=RUN, repository=REPO))
        self.assertEqual(len(puts), 2)
        self.assertIn(ld.marker_key(ENV, RUN, 'own'), puts[0])                  # the marker is written first
        self.assertIn(LOCK, puts[1])
        for put in puts:
            self.assertIn('--if-none-match', put)
        self.assertEqual(popen.call_args[0][0], ['sleep', '900'])
        self.assertNotIn('start_new_session', popen.call_args[1])
        args = mock.Mock(environment=ENV, bucket='bucket', account='111', repository=REPO, current_run=RUN)
        with mock.patch.object(ld, 'active_other_runs', return_value=[5]), self.assertRaises(SystemExit):
            ld.precheck(args)
        with mock.patch.object(ld, 'active_other_runs', return_value=[]), mock.patch.object(ld, 'head', side_effect=lambda b, a, key: {'ETag': 'x'} if key == GUARD else None), \
                self.assertRaises(SystemExit):
            ld.precheck(args)
        with mock.patch.object(ld, 'active_other_runs', return_value=[]), mock.patch.object(ld, 'head', return_value=None), mock.patch('sys.stdout', new_callable=io.StringIO):
            ld.precheck(args)


def runs_call(pages):
    """A `gh api` stand-in: pages is {(status, page): (total_count, [ids])}; anything else is an empty page."""
    seen = []
    def call(argv):
        url = argv[2]
        status = url.split('status=')[1].split('&')[0]
        page = int(url.split('&page=')[1])
        seen.append((status, page))
        total, ids = pages.get((status, page), (pages.get((status, 'total'), 0), []))
        return json.dumps({'total_count': total, 'workflow_runs': [{'id': i} for i in ids]})
    call.seen = seen
    return call


class ActiveRuns(unittest.TestCase):
    def test_every_non_terminal_status_and_every_page_is_counted_and_this_run_is_not(self):
        call = runs_call({('queued', 1): (1, [11]), ('in_progress', 1): (3, [RUN, 12]), ('in_progress', 2): (3, [13]),
                          ('waiting', 1): (1, [14]), ('pending', 1): (1, [15]), ('requested', 1): (1, [16])})
        self.assertEqual(ld.active_other_runs(REPO, RUN, call=call, per_page=2), [11, 12, 13, 14, 15, 16])
        self.assertEqual({status for status, _ in call.seen}, set(ld.ACTIVE_STATUSES))
        self.assertIn(('in_progress', 2), call.seen)

    def test_a_queued_run_alone_is_enough_to_refuse(self):
        call = runs_call({('queued', 1): (1, [99])})
        self.assertEqual(ld.active_other_runs(REPO, RUN, call=call), [99])
        args = mock.Mock(environment=ENV, bucket='bucket', account='111', repository=REPO, current_run=RUN)
        with mock.patch.object(ld, 'active_other_runs', return_value=[99]), self.assertRaises(SystemExit):
            ld.precheck(args)

    def test_an_incomplete_malformed_or_changing_listing_raises_instead_of_passing(self):
        for name, call in {
            'fewer rows than the total': runs_call({('queued', 1): (5, [1, 2]), ('queued', 2): (5, [])}),
            'malformed': lambda argv: json.dumps({'workflow_runs': 'x'}),
            'total changes between pages': runs_call({('queued', 1): (3, [1, 2]), ('queued', 2): (4, [3])}),
        }.items():
            with self.subTest(name), self.assertRaises(RuntimeError):
                ld.active_other_runs(REPO, RUN, call=call, per_page=2)
        args = mock.Mock(environment=ENV, bucket='bucket', account='111', repository=REPO, current_run=RUN)
        with mock.patch.object(ld, 'active_other_runs', side_effect=RuntimeError('incomplete')), self.assertRaises(SystemExit) as caught:
            ld.precheck(args)
        self.assertIn('could not be established', str(caught.exception))

    def test_the_hold_reports_the_lock_id_it_planted_for_the_later_phases(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp, 'out')
            with mock.patch.dict(os.environ, {'RUNNER_TEMP': tmp, 'GITHUB_OUTPUT': str(output)}), mock.patch.object(ld, 'aws'), \
                    mock.patch('subprocess.Popen'), mock.patch('sys.stdout', new_callable=io.StringIO):
                ld.plant_and_stay(mock.Mock(environment=ENV, bucket='bucket', account='111', kind='foreign', current_run=RUN, repository=REPO))
            planted = json.loads(Path(tmp, 'drill-lock.json').read_text())['ID']
            self.assertEqual(output.read_text(), 'lock_id=%s\n' % planted)


class Wiring(unittest.TestCase):
    drill = (KIT / '.github/workflows/sandbox-kit-chain-lock-drill.yml').read_text()
    orchestrator = (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text()

    def test_the_drill_shares_the_stage_concurrency_group_and_every_hold_runs_the_complete_idle_check(self):
        self.assertIn('group: sandbox-kit-${{ github.repository }}-${{ inputs.environment }}', self.drill)
        hold = self.drill.split('hold-foreign|hold-own)', 1)[1].split('check-refusal)', 1)[0]
        self.assertLess(hold.index('lock_drill.py precheck'), hold.index('with_guard.py'))

    def test_each_hold_reports_its_lock_id_and_the_checks_and_the_cleanup_receive_them(self):
        self.assertIn('lock_id: ${{ steps.phase.outputs.lock_id }}', self.drill)
        self.assertIn('expected_lock_id: ${{ needs.drill_hold_foreign.outputs.lock_id }}', self.orchestrator)
        self.assertIn('expected_lock_id: ${{ needs.drill_hold_own.outputs.lock_id }}', self.orchestrator)
        self.assertIn('lock_ids: ${{ needs.drill_hold_foreign.outputs.lock_id }},${{ needs.drill_hold_own.outputs.lock_id }}', self.orchestrator)
        self.assertEqual(self.drill.count('--expected-lock-id "$EXPECTED_LOCK_ID"'), 2)
        self.assertIn('--lock-ids "$LOCK_IDS"', self.drill)


class LostOutput(unittest.TestCase):
    """The planted lock's ID is recovered from the marker when the job output is lost, and an ambiguous lock is never deleted."""
    def setUp(self):
        self.now = datetime.datetime.now(UTC)

    def store_with(self, who, marker=True, kind='foreign', marker_id=None):
        store = Store(self.now)
        store.put(GUARD, guard_body('runner@own-host'))
        body = ld.lock_body(who, 'bucket', STATE, self.now)
        store.put(LOCK, json.dumps(body))
        if marker:
            store.put(ld.marker_key(ENV, RUN, kind), json.dumps({'run_id': str(RUN), 'repository': REPO, 'kind': kind, 'lock_id': marker_id or body['ID']}))
        return store, body['ID']

    def args(self, **kw):
        return mock.Mock(environment=ENV, bucket='bucket', account='111', repository=REPO, current_run=RUN, **kw)

    def patched(self, store):
        def fake_aws(*parts, check=True):
            if parts[:2] == ('s3', 'cp'):
                return mock.Mock(stdout=store.objects[parts[2].split('/', 3)[3]]['body'], returncode=0)
            key, etag = parts[parts.index('--key') + 1], parts[parts.index('--if-match') + 1]
            store.delete(key, etag)
            return mock.Mock(returncode=0)
        return (mock.patch.object(ld, 'head', side_effect=lambda b, a, key: None if key not in store.objects else {'ETag': store.objects[key]['etag']}),
                mock.patch.object(ld, 'aws', fake_aws), mock.patch('sys.stdout', new_callable=io.StringIO))

    def cleanup(self, store, lock_ids=''):
        a, b, c = self.patched(store)
        with a, b, c:
            ld.cleanup(self.args(lock_ids=lock_ids))

    def test_the_marker_is_enough_to_clean_up_when_the_output_was_lost(self):
        store, _ = self.store_with(ld.FOREIGN_WHO)
        self.cleanup(store, lock_ids='')                                  # no job output at all
        self.assertEqual(sorted(store.deleted), sorted([LOCK, GUARD]))     # lock and guard removed, each by exact version
        self.assertEqual(sorted(store.objects), [ld.marker_key(ENV, RUN, 'foreign')])   # the marker is retained: the role cannot delete it

    def test_no_code_path_deletes_a_marker_because_the_role_has_no_delete_permission_on_it(self):
        text = (KIT / 'scripts/operations/lock_drill.py').read_text()
        self.assertNotIn('remove_markers', text)
        deletes = [line for line in text.splitlines() if "'delete-object'" in line]
        self.assertTrue(deletes)
        for line in deletes:
            self.assertNotIn('marker', line)

    def test_the_marker_permissions_the_drill_needs_are_exactly_what_the_checked_in_policy_grants(self):
        """Read from terraform/bootstrap/main.tf, not assumed: Get and Put under the state prefix, Delete only for locks and the guard."""
        text = (KIT / 'terraform/bootstrap/main.tf').read_text()
        import re
        section = text.split('"sandboxkit-scoped-state"', 1)[1]
        statements = {re.match(r'Sid\s*=\s*"(\w+)"', block).group(1): block for block in re.split(r'(?=Sid\s*=)', section) if block.startswith('Sid')}
        own_state, locks, guard = statements['OwnState'], statements['OwnLayerLocks'], statements['OwnOperationGuard']
        self.assertIn('"s3:GetObject", "s3:PutObject"]', own_state)
        self.assertNotIn('s3:DeleteObject', own_state)                       # markers are under this statement: no delete
        self.assertIn('${each.value.state_prefix}/*"', own_state)             # ... and environments/<env>/drill/<run>/ is inside the prefix
        self.assertIn('s3:DeleteObject', locks)
        self.assertIn('*.tflock', locks)
        self.assertIn('s3:DeleteObject', guard)
        self.assertEqual(ld.marker_key('e1', 7, 'own').split('/')[:2], ['environments', 'e1'])

    def test_with_neither_an_output_nor_a_marker_the_lock_is_ambiguous_and_nothing_is_deleted(self):
        store, _ = self.store_with(ld.FOREIGN_WHO, marker=False)
        with self.assertRaises(SystemExit):
            self.cleanup(store, lock_ids='')
        self.assertEqual((store.deleted, sorted(store.objects)), ([], sorted([GUARD, LOCK])))

    def test_a_marker_for_another_lock_id_does_not_authorise_deleting_this_one(self):
        store, _ = self.store_with(ld.FOREIGN_WHO, marker_id='11111111-1111-1111-1111-111111111111')
        with self.assertRaises(SystemExit):
            self.cleanup(store, lock_ids='')
        self.assertEqual(store.deleted, [])

    def test_a_marker_that_names_another_run_or_kind_is_refused_not_trusted(self):
        for field, value in (('run_id', '1'), ('repository', 'x/y'), ('kind', 'own')):
            store, _ = self.store_with(ld.FOREIGN_WHO)
            marker = json.loads(store.objects[ld.marker_key(ENV, RUN, 'foreign')]['body'])
            marker[field] = value
            store.objects[ld.marker_key(ENV, RUN, 'foreign')]['body'] = json.dumps(marker)
            with self.subTest(field), self.assertRaises(SystemExit):
                self.cleanup(store, lock_ids='')
            self.assertEqual(store.deleted, [])

    def test_a_check_recovers_the_id_from_the_marker_and_refuses_a_conflicting_output(self):
        store, planted = self.store_with(ld.FOREIGN_WHO)
        a, b, c = self.patched(store)
        with a, b, c:
            self.assertEqual(ld.resolve_lock_id(self.args(expected_lock_id=None), 'foreign'), planted)
            self.assertEqual(ld.resolve_lock_id(self.args(expected_lock_id=planted), 'foreign'), planted)
            with self.assertRaises(SystemExit):
                ld.resolve_lock_id(self.args(expected_lock_id='someone-elses'), 'foreign')
            with self.assertRaises(SystemExit):                            # no marker for the other kind and no output
                ld.resolve_lock_id(self.args(expected_lock_id=None), 'own')

    def test_the_marker_is_written_before_the_lock_and_a_marker_failure_plants_nothing(self):
        order = []
        def failing(*parts, check=True):
            order.append(parts[parts.index('--key') + 1])
            raise RuntimeError('put failed')
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {'RUNNER_TEMP': tmp}), mock.patch.object(ld, 'aws', failing), \
                mock.patch('subprocess.Popen') as popen:
            with self.assertRaises(RuntimeError):
                ld.plant_and_stay(mock.Mock(environment=ENV, bucket='bucket', account='111', kind='own', current_run=RUN, repository=REPO))
        self.assertEqual(order, [ld.marker_key(ENV, RUN, 'own')])         # stopped at the marker: no lock, no left-behind process
        popen.assert_not_called()


if __name__ == '__main__':
    unittest.main()

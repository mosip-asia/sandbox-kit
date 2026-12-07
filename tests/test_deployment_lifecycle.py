"""`status` and `destroy` of the one deployment, against the real state and gate code.

REAL: deployment_lifecycle, the ownership, chain state, authorization, execution claim, and hold stores (conditional writes), capacity_teardown_review,
chain_gate with a later operation's authorization, chain_plan_evidence, chain_apply, chain_mark, chain_abandon, the live-run, guard and lock readers of deployment_store, and
guard_reconcile's decision for a dead run.
SIMULATED: S3 (in-memory, versioned), GitHub run and job listings, the instance states, Terraform and the survivor audit/inventory."""
import datetime as dt
import hashlib
import io
import json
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

import capacity_teardown_review
import chain_abandon
import chain_apply
import chain_authorization_dispatch as dispatch
import chain_authorization_store
import chain_gate
import chain_mark
import chain_ownership
import chain_plan_evidence
import chain_state_store
import deployment_lifecycle as lifecycle
import deployment_store
import guard_reconcile
import kit_environments as ke
import operator_stub
import verification_record
import review_preparation
from recovery_guard_fakes import ACCOUNT, BUCKET, KMS, VersionedS3, verified

from rdi_public_config import rdi_public
CONFIG = rdi_public(ke.load())
FIRST, SECOND = operator_stub.OPERATOR, 987654321                     # two accounts with Write access, as GitHub would report them
OPERATORS = operator_stub.Repository(deployer=FIRST, colleague=SECOND)
LOGINS = {FIRST: 'deployer', SECOND: 'colleague'}
REPOSITORY, REF = CONFIG['github']['repository'], 'refs/heads/' + CONFIG['github']['branch']
DEPLOY_SHA, LATER_SHA = 'a' * 40, 'b' * 40
NOW = dt.datetime.now(dt.timezone.utc)
LONG_AGO = NOW - dt.timedelta(days=45)                                # far past the 72 hour deploy authorization and any run retention
CHAIN, GENERATION = 'chain-45000000001', 'gen-0123456789abcdef'
RDI, HACKATHON = ke.reference()['id'], 'hackathon-small'
APPLIED = ('authorized', 'applying', 'applied')


def stamp(value):
    return value.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


_granted = operator_stub.granting(OPERATORS)


_config = mock.patch.object(ke, 'load', return_value=CONFIG)   # the code under test reads the same RDI-public variant the fixtures use


def setUpModule():
    _granted.start()
    _config.start()


def tearDownModule():
    _config.stop()
    _granted.stop()


class Interrupted(Exception):
    """The simulated runner dies here."""


class Deployment:
    """One environment as a deploy run left it, long ago, built through the real writers."""

    def __init__(self, environment=HACKATHON, capacity=APPLIED, later=('hosts', 'platform', 'mosip'), held=True):
        self.environment, self.s3 = environment, VersionedS3()
        self.store = chain_authorization_store.ChainAuthorizationStore(self.s3, BUCKET, ACCOUNT, KMS, environment, storage_protection_verifier=verified)
        self.common = (self.s3, BUCKET, ACCOUNT, KMS, environment)
        self.runs, self.run_number = [], 45000000001
        self.unlistable_bucket = False
        self.hosts = ['running', 'running']
        self.host_started = '2026-01-01T00:00:00+00:00'
        self.record = self.authorization('45000000001', 'deployer', DEPLOY_SHA, LONG_AGO)
        self.store.create(self.record, {'actor': 'deployer', 'repository': REPOSITORY, 'ref': REF, 'permitted': True}, LONG_AGO)
        if not held:
            return
        self.identity = {'chain_id': CHAIN, 'deployment_generation': GENERATION, 'revision': DEPLOY_SHA}
        self.ownership().acquire(authorization_id=CHAIN, **self.identity)
        self.state_store().create(CHAIN, GENERATION, DEPLOY_SHA)
        if capacity is None:
            return
        self.capacity_review, self.proposed = self.capacity_documents()
        work = self.work({'prepared.tfplan': b'capacity-plan', 'prepared-plan.json': b'{}', 'proposed-stage.json': self.proposed})
        chain_plan_evidence.retain(environment, CHAIN, 'capacity', 1, work, store=self.store)
        self.review_sha = deployment_store.capacity_review_digest(json.loads(self.proposed))
        self.put(ke.identifiers(environment, CONFIG)['state_prefix'] + '/reviews/stages/%s/stage.json' % self.review_sha, self.capacity_review)
        for status in capacity:
            self.transition('capacity', 1, status)
        for stage in later:
            for status in ('planned',) + APPLIED:
                self.transition(stage, 1, status)

    def authorization(self, run_id, actor, commit, now):
        registered = ke.environment(self.environment, CONFIG)
        return dispatch.build_authorization(
            environment=self.environment, lifecycle_scope='rehearsal-and-teardown', actor=actor, repository=REPOSITORY, ref=REF, commit=commit, run_id=run_id,
            config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(), lock_digests=dispatch._lock_digests(KIT), profile=registered['profile'],
            capabilities=dispatch._capabilities(self.environment, CONFIG), now=now)

    def capacity_documents(self):
        row = {'path': review_preparation.BUNDLE + 'machines.tfvars.json', 'sha256': 'd' * 64, 'private': True}
        review = {'environment': self.environment, 'kit_revision': DEPLOY_SHA, 'expires_at': stamp(LONG_AGO + dt.timedelta(hours=48)),
                  'stages': {'capacity': {'approved': False, 'capacity_apply_allowed': False, 'tfvars_path': row['path'], 'tfvars_sha256': row['sha256'],
                                          'bound_files': [row]}}}
        binary, document = b'capacity-plan', b'{}'
        proposed = json.loads(json.dumps(review))
        proposed['stages']['capacity'].update(plan_path='/p', plan_sha256=hashlib.sha256(binary).hexdigest(), plan_json_path='/j',
                                              plan_json_sha256=hashlib.sha256(document).hexdigest(), allowed_addresses=['x'], apply_timeout_seconds=1)
        return tuple((json.dumps(value, indent=2) + '\n').encode() for value in (review, proposed))

    def work(self, files):
        directory = tempfile.mkdtemp()
        self.addCleanup(directory)
        for name, data in files.items():
            Path(directory, name).write_bytes(data)
        return Path(directory)

    directories = []

    def addCleanup(self, directory):
        Deployment.directories.append(directory)

    def put(self, key, body):
        self.s3.put_object(Bucket=BUCKET, Key=key, Body=body, ServerSideEncryption='aws:kms', SSEKMSKeyId=KMS)

    def ownership(self):
        return chain_ownership.ChainOwnership(*self.common, storage_protection_verifier=verified)

    def state_store(self):
        return chain_state_store.ChainStateStore(*self.common, CHAIN, storage_protection_verifier=verified)

    def state(self):
        return self.state_store().read()[0]

    def teardown(self):
        return self.state()['stages'].get('teardown', [])

    def owner(self):
        return self.ownership().read()[0]

    def transition(self, stage, attempt, status):
        etag = self.state_store().read()[1]
        self.state_store().transition(etag, stage=stage, attempt=attempt, status=status, **self.identity)

    def host_rows(self):
        return [('i-%017x' % number, state, self.host_started) for number, state in enumerate(self.hosts, 1)]

    def check_recorded(self, kind, outcome='passed', *, marked=None, run_id=None):
        """One verification or journey result, written as the workflows write it."""
        self.check_number += 1
        run_id = run_id or str(45500000000 + self.check_number)
        marked = marked or self.check_started(kind, run_id=run_id)
        self.check_number += 1
        return verification_record.record(self.environment, CHAIN, kind, outcome, marked, store=self.store, run_id=run_id,
                                          run_attempt=1, commit=LATER_SHA, now=LONG_AGO + dt.timedelta(minutes=self.check_number))

    def check_started(self, kind, *, run_id=None):
        self.check_number += 1
        return verification_record.mark(self.environment, CHAIN, kind, store=self.store, hosts=self.host_rows, run_id=run_id or str(45500000000 + self.check_number),
                                        run_attempt=1, commit=LATER_SHA, now=LONG_AGO + dt.timedelta(minutes=self.check_number))

    check_number = 0

    # ---- the GitHub and AWS readers
    def collectors(self):
        deployment = self

        class Collectors(deployment_store._Collectors):
            @staticmethod
            def run(argv, **kwargs):                              # `aws s3api list-objects-v2` over the in-memory bucket
                prefix = argv[argv.index('--prefix') + 1]
                if deployment.unlistable_bucket:
                    return subprocess.CompletedProcess(argv, 255, '', 'AccessDenied')
                contents = [{'Key': key} for key in deployment.s3.objects if key.startswith(prefix)]
                return subprocess.CompletedProcess(argv, 0, json.dumps({'Contents': contents}), '')

            def _gh(self, path):
                status = path.split('status=')[1].split('&')[0]
                rows = [{'id': int(row[0]), 'path': row[2] if len(row) > 2 else lifecycle.ORCHESTRATOR_PATH} for row in deployment.runs if row[1] == status]
                return {'workflow_runs': rows, 'total_count': len(rows)}
        return Collectors(self.store_for_collectors(), self.environment, CONFIG)

    def store_for_collectors(self):
        store = self.store
        store.account_id = ACCOUNT
        return store

    def guard_key(self):
        return ke.identifiers(self.environment, CONFIG)['guard_key']

    def lock_key(self, layer='machines'):
        return ke.identifiers(self.environment, CONFIG)['state_prefix'] + '/%s/terraform.tfstate.tflock' % layer

    def leave_guard(self, run_id, *, lock=False, run_status='completed'):
        """What a destroy run that lost its runner leaves: the guard it wrote and, mid-apply, a Terraform lock."""
        self.put(self.guard_key(), json.dumps({'run_id': run_id, 'repository': REPOSITORY, 'terraform_who': 'runner@host', 'runner_name': 'GitHub Actions 7'}).encode())
        if lock:
            self.put(self.lock_key(), json.dumps({'ID': 'lock-1', 'Who': 'runner@host', 'Path': 'bucket/' + self.lock_key()[:-len('.tflock')], 'Created': stamp(NOW)}).encode())
        self.dead = {'id': int(run_id), 'path': '.github/workflows/sandbox-kit-orchestrator.yml', 'status': run_status, 'repository': {'full_name': REPOSITORY},
                     'created_at': stamp(NOW - dt.timedelta(hours=1)), 'run_started_at': stamp(NOW - dt.timedelta(hours=1)), 'updated_at': stamp(NOW + dt.timedelta(hours=1))}
        self.dead_jobs = [{'name': 'destroy_apply / apply', 'status': run_status, 'runner_name': 'GitHub Actions 7', 'runner_group_name': 'GitHub Actions',
                           'started_at': stamp(NOW - dt.timedelta(minutes=30)), 'completed_at': stamp(NOW + dt.timedelta(minutes=30))}]

    def reconcile(self, current):
        def objects(key):
            item = self.s3.objects.get(key)
            return None if item is None else {'etag': item['ETag'], 'modified': NOW, 'body': item['Body'].decode()}

        def call(argv):
            return json.dumps({'jobs': self.dead_jobs, 'total_count': len(self.dead_jobs)} if '/jobs?' in argv[2] else self.dead)
        with mock.patch.object(guard_reconcile, 'operation_scope', return_value={'bucket': BUCKET, 'account': ACCOUNT, 'repository': REPOSITORY}):
            return guard_reconcile.reconcile_dead_owner(self.environment, current, call=call, access=lambda bucket, account: (objects, self.s3.delete),
                                                        listed=lambda bucket, key: key in self.s3.objects, now=NOW + dt.timedelta(minutes=1))

    # ---- one destroy run, job by job
    def next_run(self):
        self.run_number += 1
        run_id = str(self.run_number)
        self.runs = [(run_id, 'in_progress')]
        return run_id

    def actions(self, actor=SECOND, sha=LATER_SHA, **edit):
        values = {'repository': REPOSITORY, 'ref': REF, 'sha': sha, 'event_name': 'workflow_dispatch', 'actor': LOGINS.get(actor, 'outsider'),
                  'actor_id': str(actor), 'triggering_actor': LOGINS.get(actor, 'outsider')}
        values.update(edit)
        return values

    def check(self, run_id=None, *, actor=SECOND, confirm=None, actions=None, now=None):
        run_id = run_id or self.next_run()
        event = {'sender': {'login': LOGINS.get(actor, 'outsider'), 'id': actor}, 'repository': {'full_name': REPOSITORY}}
        return lifecycle.destroy_check(
            self.environment, confirm=self.environment if confirm is None else confirm, run_id=run_id, actions=actions or self.actions(actor), event=event,
            config=CONFIG, store=self.store, collectors=self.collectors(), reconcile_guard=lambda: self.reconcile(int(run_id)),
            read_json_for=lambda chain_id: deployment_store.evidence_reader(self.store, self.environment, chain_id), now=now or NOW)

    def review(self, result, actions):
        uploaded = {}

        def fetcher(bucket, environment, sha, directory):
            assert sha == self.review_sha
            Path(directory, 'stage.json').write_bytes(self.capacity_review)

        def uploader(directory, bucket, environment, sha):
            uploaded['stage'] = Path(directory, 'stage.json').read_bytes()
        with self.named(result):
            built = capacity_teardown_review.build(self.environment, CHAIN, result['bundle_sha256'], actions=actions, config=CONFIG, store=self.store,
                                                   fetcher=fetcher, uploader=uploader, sources=[], disposal_stage=review_preparation.disposal_stage)
        return built, json.loads(uploaded['stage'])

    def plan(self, result, actions, review, *, die_before_state=False):
        gate = chain_gate.authorize(self.environment, CHAIN, 'teardown', 'plan', actions=actions, config=CONFIG, store=self.store, operation=result['authorization_id'])
        marker = ('plan of run ' + actions['sha'] + result['authorization_id']).encode()
        document = b'{"resource_changes": []}'
        proposed = json.loads(json.dumps(review))
        proposed['stages']['capacity'].update(plan_path='/p', plan_sha256=hashlib.sha256(marker).hexdigest(), plan_json_path='/j',
                                              plan_json_sha256=hashlib.sha256(document).hexdigest(), allowed_addresses=['x'])
        raw = (json.dumps(proposed, indent=2) + '\n').encode()
        work = self.work({'prepared.tfplan': marker, 'prepared-plan.json': document, 'proposed-stage.json': raw})
        factory = None
        if die_before_state:
            class Dies(chain_state_store.ChainStateStore):
                def transition(self, *args, **kwargs):
                    raise Interrupted()
            factory = Dies
        try:
            return chain_plan_evidence.retain(self.environment, CHAIN, 'teardown', gate['attempt'], work, store=self.store, review_stage='capacity', state_factory=factory)
        except chain_plan_evidence.EvidenceFailure:
            if die_before_state:
                raise Interrupted() from None
            raise

    def named(self, result):
        """How the workflow step names the later operation."""
        return mock.patch.dict(os.environ, {'KIT_OPERATION_AUTHORIZATION_ID': result['authorization_id'], 'GITHUB_RUN_ID': result['authorization_id'][6:]})

    def apply(self, result, actions, planned, issued):
        with self.named(result):
            return chain_apply.prepare(self.environment, CHAIN, 'teardown', planned['review_sha256'], planned['plan_sha256'],
                                       dt.datetime.fromisoformat(issued.replace('Z', '+00:00')), self.work({}), actions=actions, config=CONFIG, store=self.store,
                                       action='teardown', review_stage='capacity')

    def release(self, result, actions):
        return chain_abandon.run(self.environment, CHAIN, actions, config=CONFIG, store=self.store, operation=result['authorization_id'])

    def destroy(self, *, actor=SECOND, die=None):
        """One dispatched destroy, in the orchestrator's job order. `die` names the point where its runner is lost."""
        run_id = self.next_run()
        actions = self.actions(actor)

        def reached(point):
            if die == point:
                raise Interrupted()
        result = self.check(run_id, actor=actor)
        reached('checked')
        if result['teardown']:
            built, review = self.review(result, actions)
            reached('reviewed')
            planned = self.plan(result, actions, review, die_before_state=die == 'plan_evidence_uploaded')
            reached('planned')
            if die == 'authorized':
                chain_gate.authorize(self.environment, CHAIN, 'teardown', 'teardown', actions=actions, config=CONFIG, store=self.store,
                                     review_sha256=planned['review_sha256'], plan_sha256=planned['plan_sha256'],
                                     review_issued_at=dt.datetime.fromisoformat(built['review_issued_at'].replace('Z', '+00:00')),
                                     operation=result['authorization_id'])
                raise Interrupted()
            attempt = self.apply(result, actions, planned, built['review_issued_at'])['attempt']
            reached('applying')
            chain_mark.mark(self.environment, CHAIN, 'teardown', attempt, 'applied', store=self.store)
            reached('applied')
            chain_mark.mark(self.environment, CHAIN, 'teardown', attempt, 'verified', store=self.store)
        reached('verified')
        if result['release']:
            self.release(result, actions)
        return result


class Case(unittest.TestCase):
    def assert_destroyed(self, deployment, teardown_expected=True):
        self.assertEqual(deployment.owner()['status'], 'released')
        if teardown_expected:
            self.assertEqual(deployment.teardown()[-1][-1], 'verified')

    def assert_refused(self, deployment, code, **kwargs):
        before = len(deployment.s3.writes)
        with self.assertRaises(lifecycle.LifecycleRefused) as caught:
            deployment.check(**kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(len(deployment.s3.writes), before)
        self.assertNotIn('status', deployment.owner())


class Destroy(Case):
    def test_destroy_reconciles_public_entry_and_authorizes_cleanup_before_teardown(self):
        deployment = Deployment(RDI)
        for status in ('planned', 'authorized', 'applying'):
            deployment.transition('public-entry', 1, status)
        result = deployment.check()
        authorization = deployment.store.read(result['authorization_id'])[0]
        self.assertEqual(authorization['stages']['public-entry'], ['cleanup', 'plan'])
        self.assertTrue(result['public_entry_enabled'])
        self.assertEqual(result['capacity_attempt'], 1)
        self.assertEqual(deployment.state()['stages']['public-entry'][-1][-1], 'failed')

    def test_after_the_deploy_authorization_expired_the_ordinary_gate_refuses_and_destroy_completes(self):
        for environment in (HACKATHON, RDI):
            deployment = Deployment(environment)
            with self.assertRaises(chain_gate.GateRefused) as caught:
                chain_gate.authorize(environment, CHAIN, 'teardown', 'plan', actions=deployment.actions(FIRST, DEPLOY_SHA), config=CONFIG, store=deployment.store)
            self.assertEqual(str(caught.exception), 'scope')
            result = deployment.destroy(actor=FIRST)
            self.assertTrue(result['teardown'])
            self.assert_destroyed(deployment)

    def test_another_authorized_operator_at_a_newer_commit_destroys_and_releases(self):
        deployment = Deployment()
        result = deployment.destroy(actor=SECOND)
        record = deployment.store.read(result['authorization_id'])[0]
        self.assertEqual((record['actor'], record['commit'], record['stages']), ('colleague', LATER_SHA, {'teardown': ['plan', 'teardown']}))
        lifetime = dt.datetime.fromisoformat(record['expires_at'].replace('Z', '+00:00')) - dt.datetime.fromisoformat(record['issued_at'].replace('Z', '+00:00'))
        self.assertEqual(lifetime, dt.timedelta(hours=24))
        self.assert_destroyed(deployment)

    def test_a_deploy_interrupted_at_any_stage_can_be_destroyed_without_a_hold(self):
        for capacity, later in ((('authorized', 'applying'), ()), (('authorized', 'applying', 'failed'), ()), (APPLIED, ()), (APPLIED, ('hosts', 'platform'))):
            deployment = Deployment(capacity=capacity, later=later)
            self.assertTrue(deployment.destroy()['teardown'], (capacity, later))
            self.assert_destroyed(deployment)

    def test_a_deployment_that_never_applied_anything_is_only_released(self):
        for capacity in (None, (), ('failed',), ('authorized',)):
            deployment = Deployment(capacity=capacity, later=())
            result = deployment.destroy()
            self.assertEqual((result['teardown'], result['release']), (False, True), capacity)
            self.assert_destroyed(deployment, teardown_expected=False)

    def test_nothing_deployed_and_already_released_do_nothing(self):
        empty = Deployment(held=False)
        self.assertEqual(empty.check()['deployment'], 'none')
        deployment = Deployment()
        deployment.destroy()
        writes = len(deployment.s3.writes)
        again = deployment.check()
        self.assertEqual((again['deployment'], again['teardown'], again['release']), ('released', False, False))
        self.assertEqual(len(deployment.s3.writes), writes)

    def test_a_new_deploy_can_take_the_released_environment(self):
        deployment = Deployment()
        deployment.destroy()
        deployment.ownership().acquire(chain_id='chain-46000000000', deployment_generation='gen-next', revision=LATER_SHA, authorization_id='chain-46000000000')


class Interruption(Case):
    POINTS = ('checked', 'reviewed', 'plan_evidence_uploaded', 'planned', 'authorized', 'applying', 'applied', 'verified')

    def test_destroy_interrupted_at_every_point_completes_on_the_next_dispatch(self):
        for environment in (HACKATHON, RDI):
            for point in self.POINTS:
                with self.subTest(environment=environment, point=point):
                    deployment = Deployment(environment)
                    with self.assertRaises(Interrupted):
                        deployment.destroy(die=point)
                    self.assertNotIn('status', deployment.owner())
                    result = deployment.destroy(actor=FIRST)
                    self.assertEqual(result['teardown'], point != 'verified')
                    self.assert_destroyed(deployment)

    def test_the_open_attempt_is_ended_with_the_only_legal_status(self):
        for point, expected in (('plan_evidence_uploaded', 'expired'), ('planned', 'expired'), ('authorized', 'failed'), ('applying', 'failed'), ('applied', 'failed')):
            deployment = Deployment()
            with self.assertRaises(Interrupted):
                deployment.destroy(die=point)
            result = deployment.check()
            self.assertEqual([row['now'] for row in result['settled']], [expected], point)
            self.assertEqual(deployment.teardown()[-1][-1], expected, point)

    def test_repeated_interruptions_never_exhaust_the_right_to_destroy(self):
        deployment = Deployment()
        for point in ('applying',) * 7 + ('planned', 'applied', 'plan_evidence_uploaded'):
            with self.assertRaises(Interrupted):
                deployment.destroy(die=point)
        deployment.destroy()
        self.assertEqual(len(deployment.teardown()), 11)
        self.assert_destroyed(deployment)

    def test_a_dead_runs_guard_and_lock_are_released_and_destroy_completes(self):
        for lock in (False, True):
            deployment = Deployment()
            with self.assertRaises(Interrupted):
                deployment.destroy(die='applying')
            deployment.leave_guard(str(deployment.run_number), lock=lock)
            deployment.destroy()
            self.assertNotIn(deployment.guard_key(), deployment.s3.objects)
            self.assertNotIn(deployment.lock_key(), deployment.s3.objects)
            self.assert_destroyed(deployment)

    def test_an_unproven_guard_or_a_lock_without_a_guard_stops_before_anything_changes(self):
        deployment = Deployment()
        deployment.leave_guard('44999999999', run_status='in_progress')
        self.assert_refused(deployment, 'guard_held')
        self.assertIn(deployment.guard_key(), deployment.s3.objects)
        deployment = Deployment()
        deployment.leave_guard('44999999999', lock=True)
        deployment.dead_jobs[0]['runner_name'] = 'another runner'            # the lock's owner cannot be tied to a job
        self.assert_refused(deployment, 'guard_held')
        self.assertIn(deployment.lock_key(), deployment.s3.objects)
        deployment = Deployment()
        deployment.put(deployment.lock_key(), b'{}')
        self.assert_refused(deployment, 'state_lock_held')
        deployment = Deployment()
        deployment.unlistable_bucket = True                                  # a lock listing that fails is never "no lock"
        before = len(deployment.s3.writes)
        with self.assertRaises(RuntimeError):
            deployment.check()
        self.assertEqual(len(deployment.s3.writes), before)


class Refusals(Case):
    def test_operator_confirmation_and_configuration(self):
        deployment = Deployment()
        self.assert_refused(deployment, 'confirmation', confirm='')
        self.assert_refused(deployment, 'confirmation', confirm=RDI)
        self.assert_refused(deployment, 'actor', actor=555)
        self.assert_refused(deployment, 'actor', actions=deployment.actions(SECOND, triggering_actor='deployer'))      # a rerun by someone else
        self.assert_refused(deployment, 'configuration', actions=deployment.actions(SECOND, ref='refs/heads/other'))
        self.assert_refused(deployment, 'configuration', actions=deployment.actions(SECOND, repository='someone/fork'))

    def test_live_runs_block_destroy(self):
        for extra, code in ((('45000000001', 'in_progress'), 'deployment_run_live'), (('45000000001', 'queued'), 'deployment_run_live'),
                            (('45000000001', 'waiting'), 'deployment_run_live'), (('44000000000', 'in_progress'), 'another_run_live')):
            deployment = Deployment()
            run_id = deployment.next_run()
            deployment.runs.append(extra)
            self.assert_refused(deployment, code, run_id=run_id)
        deployment = Deployment()
        run_id = deployment.next_run()
        deployment.runs = []
        self.assert_refused(deployment, 'liveness_unproven', run_id=run_id)

    def test_a_waiting_run_of_another_workflow_blocks(self):
        for status in ('queued', 'waiting', 'pending', 'requested'):
            for path in ('.github/workflows/sandbox-kit-orchestrator-dev-n1-to-end.yml', '.github/workflows/sandbox-kit-reference-stages.yml', ''):
                deployment = Deployment()
                run_id = deployment.next_run()
                deployment.runs.append(('46000000000', status, path))
                self.assert_refused(deployment, 'another_run_live', run_id=run_id)

    def test_ownership_without_chain_state_is_reported_and_released(self):
        deployment = Deployment(held=False)
        deployment.hosts = []
        deployment.ownership().acquire(chain_id=CHAIN, deployment_generation=GENERATION, revision=DEPLOY_SHA, authorization_id=CHAIN)
        before = len(deployment.s3.writes)
        report = lifecycle.status(HACKATHON, store=deployment.store, collectors=deployment.collectors(), instances=lambda: [], hosts=lambda: [])
        self.assertEqual((report['deployment'], report['chain_state_present'], report['next']), ('held', False, ['destroy']))
        self.assertIn('no chain state', lifecycle.status_summary(report))
        self.assertEqual(len(deployment.s3.writes), before)
        deployment.identity = {'chain_id': CHAIN, 'deployment_generation': GENERATION, 'revision': DEPLOY_SHA}
        result = deployment.destroy()
        self.assertEqual((result['teardown'], result['release']), (False, True))
        self.assertEqual(deployment.owner()['status'], 'released')

    def test_a_lock_without_a_guard_blocks_a_release_too(self):
        deployment = Deployment(capacity=None)
        deployment.put(deployment.lock_key(), b'{}')
        self.assert_refused(deployment, 'state_lock_held')
        report = lifecycle.status(HACKATHON, store=deployment.store, collectors=deployment.collectors(), instances=lambda: [], hosts=lambda: [])
        self.assertEqual(report['next'], ['status'])

    def test_a_queued_run_behind_this_one_does_not_block(self):
        deployment = Deployment()
        run_id = deployment.next_run()
        deployment.runs.append(('46000000000', 'queued'))
        self.assertTrue(deployment.check(run_id)['teardown'])

    def test_a_paused_deployment_is_destroyed_as_it_is(self):
        for environment in (HACKATHON, RDI):
            deployment = Deployment(environment, later=('hosts', 'platform', 'mosip', 'pause'))
            deployment.hosts = ['stopped', 'stopped']
            self.assertTrue(deployment.destroy()['teardown'])
            self.assert_destroyed(deployment)

    def test_missing_capacity_review_and_differing_records(self):
        deployment = Deployment()
        del deployment.s3.objects[ke.identifiers(HACKATHON, CONFIG)['state_prefix'] + '/reviews/stages/%s/stage.json' % deployment.review_sha]
        self.assert_refused(deployment, 'no_capacity_review')
        deployment = Deployment()
        deployment.store.read = lambda chain_id: (dict(deployment.record, commit=LATER_SHA), 'v', 'd')
        self.assert_refused(deployment, 'deployment_records_differ')


class OperationPermission(Case):
    """What a later operation's authorization does NOT allow."""
    def setUp(self):
        self.deployment = Deployment()
        self.run_id = self.deployment.next_run()
        self.result = self.deployment.check(self.run_id)
        self.actions = self.deployment.actions()

    def gate(self, stage, action, **kwargs):
        kwargs.setdefault('operation', self.result['authorization_id'])
        return chain_gate.authorize(HACKATHON, kwargs.pop('chain', CHAIN), stage, action, actions=kwargs.pop('actions', self.actions), config=CONFIG,
                                    store=self.deployment.store, **kwargs)

    def test_authorization_remains_valid_after_six_hours(self):
        self.assertEqual(self.gate('teardown', 'plan', now=NOW + dt.timedelta(hours=7))['attempt'], 1)

    def test_only_the_teardown_at_this_commit_by_this_actor_before_it_expires(self):
        self.assertEqual(self.gate('teardown', 'plan')['attempt'], 1)
        for stage, action in (('mosip', 'deploy'), ('platform', 'plan'), ('capacity', 'deploy'), ('pause', 'pause'), ('resume', 'plan'), ('teardown', 'delete-data')):
            with self.subTest(stage=stage, action=action), self.assertRaises(chain_gate.GateRefused):
                self.gate(stage, action)
        for kwargs in ({'chain': 'chain-1'}, {'actions': self.deployment.actions(FIRST)}, {'actions': self.deployment.actions(sha=DEPLOY_SHA)},
                       {'now': NOW + dt.timedelta(hours=24, minutes=1)}, {'operation': CHAIN}, {'operation': 'chain-1'}):
            with self.subTest(kwargs=kwargs), self.assertRaises(chain_gate.GateRefused):
                self.gate('teardown', 'plan', **kwargs)

    def test_even_a_full_scope_authorization_cannot_deploy_to_the_existing_chain(self):
        later = self.deployment.authorization('45000000099', 'colleague', LATER_SHA, NOW)
        self.deployment.store.create(later, {'actor': 'colleague', 'repository': REPOSITORY, 'ref': REF, 'permitted': True}, NOW)
        with self.assertRaises(chain_gate.GateRefused) as caught:
            self.gate('mosip', 'plan', operation=later['id'])
        self.assertEqual(str(caught.exception), 'operation')

    def test_the_operation_must_be_the_running_runs_own(self):
        own = self.result['authorization_id']
        self.assertEqual(chain_gate.operation_from_environment({'KIT_OPERATION_AUTHORIZATION_ID': own, 'GITHUB_RUN_ID': own[6:]}), own)
        self.assertIsNone(chain_gate.operation_from_environment({'GITHUB_RUN_ID': own[6:]}))
        for env in ({'KIT_OPERATION_AUTHORIZATION_ID': own, 'GITHUB_RUN_ID': '1'}, {'KIT_OPERATION_AUTHORIZATION_ID': own},
                    {'KIT_OPERATION_AUTHORIZATION_ID': own, 'GITHUB_RUN_ID': own[6:], 'GITHUB_RUN_ATTEMPT': '2'}):
            with self.assertRaises(ValueError):
                chain_gate.operation_from_environment(env)

    def test_release_needs_a_verified_teardown_and_the_operations_own_authorization(self):
        with self.assertRaises(chain_abandon.AbandonFailure) as caught:
            self.deployment.release(self.result, self.actions)
        self.assertEqual(str(caught.exception), 'stages_present')
        for actions in (self.deployment.actions(FIRST), self.deployment.actions(sha=DEPLOY_SHA)):
            with self.assertRaises(chain_abandon.AbandonFailure):
                self.deployment.release(self.result, actions)
        with self.assertRaises(chain_abandon.AbandonFailure):
            chain_abandon.run(HACKATHON, CHAIN, self.actions, config=CONFIG, store=self.deployment.store, operation=self.result['authorization_id'],
                              now=NOW + dt.timedelta(hours=7))

    def test_the_deploy_runs_own_release_still_requires_its_actor(self):
        with self.assertRaises(chain_abandon.AbandonFailure) as caught:
            chain_abandon.run(HACKATHON, CHAIN, self.actions, config=CONFIG, store=self.deployment.store)
        self.assertEqual(str(caught.exception), 'authorization_read')


class Status(Case):
    def read(self, deployment):
        before = len(deployment.s3.writes)
        result = lifecycle.status(deployment.environment, store=deployment.store, collectors=deployment.collectors(), instances=lambda: list(deployment.hosts), hosts=deployment.host_rows)
        self.assertEqual(len(deployment.s3.writes), before)
        self.assertTrue(lifecycle.status_summary(result))
        return result

    def test_none_released_and_held(self):
        empty = Deployment(held=False)
        empty.hosts = []
        self.assertEqual((self.read(empty)['deployment'], self.read(empty)['next']), ('none', ['start', 'deploy']))
        deployment = Deployment()
        result = self.read(deployment)
        self.assertEqual((result['deployment'], result['chain_id'], result['power'], result['next']), ('held', CHAIN, 'running', ['destroy']))
        self.assertEqual((result['development_hold_recorded'], result['deployment_verified'], result['retention_date']), (False, False, None))
        self.assertEqual(result['deploy_authorization_expires_at'], deployment.record['expires_at'])
        deployment.destroy()
        deployment.hosts = []
        self.assertEqual((self.read(deployment)['deployment'], self.read(deployment)['next']), ('released', ['start', 'deploy']))

    def test_next_is_only_status_while_a_run_that_would_block_destroy_exists_and_its_own_run_does_not_count(self):
        deployment = Deployment()
        for runs, expected in (([('46000000000', 'in_progress')], ['status']),
                               ([('46000000000', 'queued', '.github/workflows/sandbox-kit-reference-stages.yml')], ['status']),
                               ([('46000000000', 'queued')], ['destroy']),                       # a waiting orchestrator run does not block destroy
                               ([('46000000009', 'in_progress')], ['destroy'])):                # the status run itself
            deployment.runs = runs
            result = lifecycle.status(HACKATHON, store=deployment.store, collectors=deployment.collectors(), instances=lambda: ['running'], hosts=deployment.host_rows, run_id='46000000009')
            self.assertEqual(result['next'], expected, runs)
            self.assertIn('Other runs that block', lifecycle.status_summary(result))

    def deployed(self):
        deployment = Deployment()
        deployment.transition('mosip', 1, 'verified')
        return deployment

    def checks(self, result):
        return (result['checks']['workloads']['state'], result['checks']['browser-journey']['state'], result['deployment_verified'])

    def power_cycle(self, deployment, number=1, started='2026-02-01T00:00:00+00:00'):
        for stage in ('pause', 'resume'):
            for status_name in ('planned',) + APPLIED + ('verified',):
                deployment.transition(stage, number, status_name)
        deployment.host_started = started

    def test_a_completed_deploy_is_verified_only_while_both_checks_describe_the_hosts_as_they_are(self):
        deployment = self.deployed()
        result = self.read(deployment)
        self.assertEqual((result['deployment_complete'], self.checks(result), result['next']), (True, ('not run', 'not run', False), ['pause', 'verify', 'destroy']))
        deployment.check_recorded('workloads')
        self.assertEqual(self.checks(self.read(deployment)), ('passed', 'not run', False))
        deployment.check_recorded('browser-journey')
        result = self.read(deployment)
        self.assertEqual((self.checks(result), result['verification'], result['browser_journey']),
                         (('passed', 'passed', True), 'current: workloads and browser journey passed', 'passed'))
        self.assertNotIn('RETAINED', lifecycle.status_summary(result).upper().split('RETENTION')[0])

    def test_a_pause_and_resume_makes_both_results_stale_until_each_is_repeated(self):
        deployment = self.deployed()
        for kind in verification_record.KINDS:
            deployment.check_recorded(kind)
        deployment.hosts = ['stopped', 'stopped']
        result = self.read(deployment)
        self.assertEqual((self.checks(result), result['verification']), (('hosts not running', 'hosts not running', False), 'not current: the hosts are not running'))
        deployment.hosts = ['running', 'running']
        self.power_cycle(deployment)
        result = self.read(deployment)
        self.assertEqual((self.checks(result), result['verification']), (('stale', 'stale', False), 'retained, not verified since the hosts last changed'))
        self.assertIn('STALE'.lower(), lifecycle.status_summary(result))
        deployment.check_recorded('workloads')
        self.assertEqual(self.checks(self.read(deployment)), ('passed', 'stale', False))
        deployment.check_recorded('browser-journey')
        self.assertTrue(self.read(deployment)['deployment_verified'])

    def test_a_host_restarted_outside_the_kit_also_makes_results_stale(self):
        deployment = self.deployed()
        for kind in verification_record.KINDS:
            deployment.check_recorded(kind)
        deployment.host_started = '2026-03-01T00:00:00+00:00'
        self.assertEqual(self.checks(self.read(deployment)), ('stale', 'stale', False))

    def test_the_newest_record_wins_and_a_failure_is_never_hidden_by_an_older_pass(self):
        deployment = self.deployed()
        for kind in verification_record.KINDS:
            deployment.check_recorded(kind)
        deployment.check_recorded('browser-journey', 'failed')
        result = self.read(deployment)
        self.assertEqual((self.checks(result), result['verification']), (('passed', 'failed', False), 'retained, not fully verified: the latest check failed'))
        self.assertIn('RETAINED, NOT FULLY VERIFIED', lifecycle.status_summary(result))
        deployment.check_recorded('browser-journey')
        self.assertTrue(self.read(deployment)['deployment_verified'])

    def test_a_check_that_starts_and_never_finishes_replaces_the_older_pass(self):
        deployment = self.deployed()
        for kind in verification_record.KINDS:
            deployment.check_recorded(kind)
        marked = deployment.check_started('browser-journey', run_id='45500000900')
        result = self.read(deployment)
        self.assertEqual((self.checks(result), result['verification']),
                         (('passed', 'incomplete', False), 'retained, not fully verified: the latest check did not finish'))
        deployment.check_recorded('browser-journey', marked=marked, run_id='45500000900')
        self.assertTrue(self.read(deployment)['deployment_verified'])

    def mark_with_failures(self, deployment, failures, run_id):
        pauses = []

        def hosts():
            if failures:
                raise failures.pop(0)
            return deployment.host_rows()
        return (verification_record.mark_or_explain(HACKATHON, CHAIN, 'workloads', store=deployment.store, hosts=hosts, sleep=pauses.append, run_id=run_id,
                                                    run_attempt=1, commit=LATER_SHA, now=LONG_AGO + dt.timedelta(days=1)), pauses)

    def test_a_required_start_record_is_retried_and_only_a_first_ever_check_may_go_without_it(self):
        deployment = self.deployed()
        broken = lambda: [RuntimeError('listing failed')] * 3
        marked, pauses = self.mark_with_failures(deployment, broken()[:2], '45500000901')
        self.assertEqual((marked['chain_id'], pauses), (CHAIN, [5, 20]))
        fresh = self.deployed()
        self.assertEqual(self.mark_with_failures(fresh, broken(), '45500000902'), (None, [5, 20]))         # nothing older could look current
        deployment.check_recorded('workloads')
        with self.assertRaises(RuntimeError):
            self.mark_with_failures(deployment, broken(), '45500000903')

    def test_a_check_that_began_before_a_power_change_does_not_describe_the_state_after_it(self):
        deployment = self.deployed()
        started = {kind: deployment.check_started(kind, run_id='45500000600') for kind in verification_record.KINDS}
        self.power_cycle(deployment)
        for kind, before in started.items():
            deployment.check_recorded(kind, marked=before, run_id='45500000600')
        self.assertEqual(self.checks(self.read(deployment)), ('stale', 'stale', False))

    def test_records_are_write_once_bound_to_their_deployment_and_never_read_as_absent_when_wrong(self):
        deployment = self.deployed()
        marked = deployment.check_started('workloads', run_id='45500000777')
        value = deployment.check_recorded('workloads', run_id='45500000777', marked=marked)
        with self.assertRaises(Exception):
            deployment.check_recorded('workloads', run_id='45500000777', marked=marked)
        for wrong in (dict(marked, chain_id='chain-1'), dict(marked, environment=RDI)):
            with self.assertRaises(ValueError):
                deployment.check_recorded('workloads', marked=wrong)
        deployment.put('environments/%s/chains/%s/verifications/workloads/45500000888-1.json' % (HACKATHON, CHAIN), json.dumps(value).encode())
        with self.assertRaises(verification_record.RecordUnreadable):
            self.read(deployment)
        deployment.s3.unlistable = 'verifications'
        with self.assertRaises(Exception):
            self.read(deployment)

    def test_next_operations_follow_power_and_destroy_always_remains(self):
        deployment = self.deployed()
        for hosts, expected in ((['stopped', 'stopped'], ['resume', 'destroy']), (['running', 'stopped'], ['pause', 'resume', 'destroy']), ([], ['destroy'])):
            deployment.hosts = hosts
            self.assertEqual(self.read(deployment)['next'], expected, hosts)
        self.assertTrue(deployment.destroy()['teardown'])
        self.assert_destroyed(deployment)
        deployment = self.deployed()
        deployment.runs = [('45000000001', 'in_progress')]
        result = self.read(deployment)
        self.assertEqual((result['deployment_complete'], result['verification']), (False, 'incomplete'))

    def test_changing_hosts_still_offer_destroy(self):
        deployment = Deployment()
        deployment.transition('mosip', 1, 'verified')
        for hosts in (['stopping', 'stopped'], ['pending', 'running']):
            deployment.hosts = hosts
            self.assertEqual((self.read(deployment)['power'], self.read(deployment)['next']), ('changing', ['status', 'destroy']), hosts)

    def test_live_paused_guarded_and_recorded_hold(self):
        deployment = Deployment()
        deployment.runs = [('45000000001', 'in_progress')]
        self.assertEqual(self.read(deployment)['next'], ['status', 'cancel'])
        deployment.runs, deployment.hosts = [], ['stopped', 'stopped']
        self.assertEqual((self.read(deployment)['power'], self.read(deployment)['next']), ('stopped', ['destroy']))
        deployment.hosts = ['running', 'stopping']
        deployment.leave_guard('44999999999', lock=True)
        deployment_store.DevStore(*deployment.common, verified).write_hold({'chain_id': CHAIN})
        result = self.read(deployment)
        self.assertEqual((result['power'], result['guard_present'], result['state_locks'], result['development_hold_recorded']), ('changing', True, ['machines'], True))

    def test_an_unreadable_listing_is_an_error_not_an_absence(self):
        deployment = Deployment()
        deployment.s3.unlistable = 'chain-ownership'
        with self.assertRaises(Exception):
            self.read(deployment)


class OneDeployment(Case):
    """Real ownership records of both registered environments, read through the real `owner` command that chain_start runs under the other environment's role."""
    def read_other(self, deployments):
        """chain_start's real reader; its child process is the real `owner` command, run here against that environment's store."""
        import chain_start

        def run(argv, **kwargs):
            environment = argv[-1]
            with mock.patch.object(ke, 'load', return_value=CONFIG), mock.patch.object(ke, 'check', return_value=[]), \
                    mock.patch.object(dispatch, 'authorization_store', return_value=deployments[environment].store), \
                    mock.patch('sys.stdout', io.StringIO()) as out, mock.patch('sys.stderr', io.StringIO()):
                try:
                    code = lifecycle.main(argv[2:])
                except SystemExit as stopped:
                    code = stopped.code
            return subprocess.CompletedProcess(argv, code, out.getvalue(), '')
        return lambda environment, config: chain_start.read_other_deployment(environment, config, env={}, run=run, token=lambda env: 'token')

    def test_a_second_environment_is_refused_while_the_first_is_held_and_allowed_after_its_destroy(self):
        import chain_start
        for first, second in ((HACKATHON, RDI), (RDI, HACKATHON)):
            with self.subTest(first=first):
                held, other = Deployment(first), Deployment(second, held=False)
                read = self.read_other({first: held, second: other})
                with self.assertRaises(chain_start.StartFailure) as caught:
                    chain_start.require_sole_deployment(second, CONFIG, read)
                self.assertEqual(str(caught.exception), 'other_environment_deployed:' + first)
                chain_start.require_sole_deployment(first, CONFIG, read)              # its own ownership is judged by acquire, not here
                held.destroy()
                chain_start.require_sole_deployment(second, CONFIG, read)

    def test_an_unreadable_ownership_history_refuses(self):
        import chain_start
        held, other = Deployment(HACKATHON), Deployment(RDI, held=False)
        held.s3.unlistable = 'chain-ownership'
        with self.assertRaises(chain_start.StartFailure) as caught:
            chain_start.require_sole_deployment(RDI, CONFIG, self.read_other({HACKATHON: held, RDI: other}))
        self.assertEqual(str(caught.exception), 'other_environment_unreadable:' + HACKATHON)


class Command(Case):
    """The workflow's own commands, with only the cloud and GitHub readers replaced."""
    def run_main(self, deployment, argv, run_id='45000000009'):
        with tempfile.TemporaryDirectory() as directory:
            event, output, summary = (Path(directory, name) for name in ('event', 'output', 'summary'))
            event.write_text(json.dumps({'sender': {'login': 'colleague', 'id': SECOND}, 'repository': {'full_name': REPOSITORY}}))
            output.touch()
            deployment.runs = [(run_id, 'in_progress')]
            env = {'GITHUB_RUN_ID': run_id, 'GITHUB_REPOSITORY': REPOSITORY, 'GITHUB_REF': REF, 'GITHUB_SHA': LATER_SHA, 'GITHUB_EVENT_NAME': 'workflow_dispatch',
                   'GITHUB_ACTOR': 'colleague', 'GITHUB_ACTOR_ID': str(SECOND), 'GITHUB_TRIGGERING_ACTOR': 'colleague', 'GITHUB_EVENT_PATH': str(event),
                   'GITHUB_OUTPUT': str(output), 'GITHUB_STEP_SUMMARY': str(summary)}
            collectors = deployment.collectors()
            with mock.patch.dict(os.environ, env), mock.patch.object(ke, 'load', return_value=CONFIG), mock.patch.object(ke, 'check', return_value=[]), \
                    mock.patch.object(dispatch, 'authorization_store', return_value=deployment.store), \
                    mock.patch.object(deployment_store, '_Collectors', lambda *a: collectors), \
                    mock.patch.object(lifecycle, 'instance_reader', lambda *a: lambda: list(deployment.hosts)), \
                    mock.patch.object(verification_record, 'host_reader', lambda *a: deployment.host_rows), \
                    mock.patch('sys.stdout', io.StringIO()), mock.patch('sys.stderr', io.StringIO()) as errors:
                try:
                    code = lifecycle.main(argv)
                except SystemExit as stopped:
                    code = stopped.code
            return code, dict(line.split('=', 1) for line in output.read_text().splitlines()), summary.read_text() if summary.exists() else '', errors.getvalue()

    def test_destroy_check_writes_exactly_the_outputs_the_workflow_reads(self):
        import re
        text = (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text()
        wanted = set(re.findall(r'needs\.destroy_check\.outputs\.(\w+)', text))
        code, outputs, summary, errors = self.run_main(Deployment(), ['destroy-check', '--environment', HACKATHON, '--confirm', HACKATHON])
        self.assertEqual(code, 0, errors)
        self.assertEqual(set(outputs), wanted)
        self.assertEqual((outputs['teardown'], outputs['release'], outputs['chain_id']), ('true', 'true', CHAIN))
        self.assertIn('Destroy', summary)

    def test_a_refusal_exits_nonzero_with_its_code_and_no_outputs(self):
        code, outputs, _, errors = self.run_main(Deployment(), ['destroy-check', '--environment', HACKATHON, '--confirm', 'wrong'])
        self.assertNotEqual(code, 0)
        self.assertEqual(outputs, {})
        self.assertIn('Refused (confirmation)', errors)

    def test_a_re_run_of_destroy_is_refused_with_its_own_code(self):
        deployment = Deployment()
        before = len(deployment.s3.writes)
        with mock.patch.dict(os.environ, {'GITHUB_RUN_ATTEMPT': '2'}):
            code, outputs, _, errors = self.run_main(deployment, ['destroy-check', '--environment', HACKATHON, '--confirm', HACKATHON])
        self.assertNotEqual(code, 0)
        self.assertIn('Refused (rerun)', errors)
        self.assertEqual((outputs, len(deployment.s3.writes)), ({}, before))

    def test_status(self):
        code, _, summary, errors = self.run_main(Deployment(), ['status', '--environment', HACKATHON])
        self.assertEqual(code, 0, errors)
        self.assertIn('Deployment: **held**', summary)


if __name__ == '__main__':
    unittest.main()

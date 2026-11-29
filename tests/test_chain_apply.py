"""Tests for apply preparation: gate first, then verified evidence, then the only approval."""
import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_apply
import chain_authorization_dispatch as dispatch
import kit_environments as ke
from test_chain_gate import Chain, Claims, Owner

NOW = dt.datetime(2026, 11, 17, 12, 0, tzinfo=dt.timezone.utc)
SHA = 'a' * 40
PREFIX = 'environments/e/chains/chain-1/capacity/plan/1/'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Client:
    def __init__(self, objects):
        self.objects = objects

    def put_object(self, **kw):
        if kw['Key'] in self.objects:
            raise RuntimeError('exists')
        self.objects[kw['Key']] = kw['Body']

    def get_object(self, **kw):
        return {'Body': io.BytesIO(self.objects[kw['Key']])}

    def head_object(self, **kw):
        body = self.objects[kw['Key']]
        return {'ContentLength': len(body), 'ServerSideEncryption': 'aws:kms',
                'SSEKMSKeyId': 'arn:aws:kms:ap-south-1:123456789012:key/k',
                'ETag': '"fixture"', 'VersionId': 'v1'}


class StoreWith:
    account_id, bucket = '123456789012', 'bucket'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/k'
    storage_protection_verifier = staticmethod(lambda: True)

    def __init__(self, record, objects):
        self.record, self.client = record, Client(objects)

    def read(self, authorization_id):
        return self.record, 'v', 'd'


def evidence(env, review_edit=None, tamper=None, lifecycle_action=None, evidence_stage='capacity'):
    binary, document = b'binary-plan', b'{"resource_changes": []}'
    candidate = {'approved': False, 'plan_path': '/p/prepared.tfplan', 'plan_sha256': sha(binary),
                 'plan_json_sha256': sha(document), 'capacity_apply_allowed': False}
    if lifecycle_action is not None:
        candidate['action'] = lifecycle_action
    review = {'kit_revision': SHA, 'expires_at': '2026-11-18T00:00:00+00:00', 'environment': env,
              'stages': {'capacity': candidate}}
    review.update(review_edit or {})
    raw = {'prepared.tfplan': binary, 'prepared-plan.json': document,
           'proposed-stage.json': json.dumps(review).encode()}
    manifest = {'files': {k: {'sha256': sha(v), 'bytes': len(v)} for k, v in raw.items()}}
    prefix = PREFIX.replace('environments/e/', 'environments/%s/' % env).replace('/capacity/', '/' + evidence_stage + '/')
    objects = {prefix + k: v for k, v in raw.items()}
    objects[prefix + 'plan-evidence.json'] = json.dumps(manifest).encode()
    if tamper:
        objects[PREFIX.replace('environments/e/', 'environments/%s/' % env) + tamper] = b'tampered'
    return objects, raw


class ApplyTests(unittest.TestCase):
    def test_lifecycle_approval_does_not_grant_capacity_apply_permission(self):
        proposed = {'kit_revision': SHA, 'expires_at': '2026-11-20T00:00:00+00:00',
                    'stages': {'capacity': {'action': 'pause', 'approved': False,
                                             'capacity_apply_allowed': False, 'plan_path': '/p/plan'}}}
        result = chain_apply.approved_review(proposed, 'capacity', 'chain-123456', SHA, NOW, action='pause')
        stage = result['stages']['capacity']
        self.assertTrue(stage['approved'])
        self.assertFalse(stage['capacity_apply_allowed'])
        self.assertEqual(stage['capacity_lifecycle_authorized'], 'pause')
        with self.assertRaisesRegex(ValueError, 'match the capacity action'):
            chain_apply.approved_review(proposed, 'capacity', 'chain-123456', SHA, NOW, action='resume')
        with self.assertRaisesRegex(ValueError, 'cannot grant capacity apply'):
            chain_apply.approved_review(proposed, 'capacity', 'chain-123456', SHA, NOW,
                                        capacity=True, action='pause')

    def setUp(self):
        Chain.transitions, Chain.stages = [], {'capacity': [['planned']]}
        self.config = ke.load()
        self.env = next(e for e, v in self.config['environments'].items() if v['profile'] == 'hackathon')
        registered = ke.environment(self.env, self.config)
        self.record = dispatch.build_authorization(
            environment=self.env, lifecycle_scope='rehearsal-and-teardown', actor='operator',
            repository=self.config['github']['repository'], ref='refs/heads/' + self.config['github']['branch'],
            commit=SHA, run_id='1', config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(),
            lock_digests=dispatch._lock_digests(KIT), profile=registered['profile'],
            capabilities=dispatch._capabilities(self.env, self.config), now=NOW)
        self.actions = {'repository': self.config['github']['repository'],
                        'ref': 'refs/heads/' + self.config['github']['branch'], 'sha': SHA,
                        'actor': 'operator', 'triggering_actor': 'operator'}

    def prepare(self, objects, raw, owner=None, claims=None, actions=None, action='deploy', stage='capacity',
                review_stage=None):
        with tempfile.TemporaryDirectory() as directory:
            result = chain_apply.prepare(
                self.env, 'chain-1', stage, sha(raw['proposed-stage.json']), sha(raw['prepared.tfplan']), NOW,
                directory, actions=actions or self.actions, now=NOW, config=self.config,
                store=StoreWith(self.record, objects), state_factory=Chain, ownership=owner or Owner(),
                claims=claims or Claims(), action=action, review_stage=review_stage)
            written = {p.name: p.read_bytes() for p in Path(directory).iterdir()}
        return result, written

    def test_claims_then_restores_verified_evidence_and_writes_the_approved_review(self):
        objects, raw = evidence(self.env)
        claims = Claims()
        result, written = self.prepare(objects, raw, claims=claims)
        self.assertEqual(len(claims.claimed), 1)
        self.assertEqual([t[1]['status'] for t in Chain.transitions], ['authorized', 'applying'])
        approved = json.loads(written['approved-stage.json'])
        stage = approved['stages']['capacity']
        self.assertEqual((stage['approved'], stage['authorization_id'], stage['capacity_apply_allowed']),
                         (True, 'chain-1', True))
        self.assertEqual((written['prepared.tfplan'], result['approved_review_sha256']),
                         (raw['prepared.tfplan'], sha(written['approved-stage.json'])))

    def test_a_refused_gate_restores_nothing_and_approves_nothing(self):
        objects, raw = evidence(self.env)
        for kwargs in ({'actions': {**self.actions, 'actor': 'intruder'}}, {'owner': Owner(fail=True)}):
            Chain.transitions = []
            with self.subTest(kwargs=list(kwargs)), self.assertRaises(chain_apply.ApplyRefused) as caught:
                self.prepare(objects, raw, **kwargs)
            self.assertEqual(str(caught.exception), 'gate')
            self.assertEqual(Chain.transitions, [])

    def test_tampered_evidence_is_refused_and_the_attempt_is_never_marked_applying(self):
        for name in ('prepared.tfplan', 'proposed-stage.json'):
            Chain.transitions = []
            objects, raw = evidence(self.env, tamper=name)
            with self.subTest(name=name), self.assertRaises(chain_apply.ApplyRefused) as caught:
                self.prepare(objects, raw)
            self.assertEqual(str(caught.exception), 'evidence')
            self.assertNotIn('applying', [t[1]['status'] for t in Chain.transitions])

    def test_only_an_unexpired_unapproved_single_stage_at_this_commit_is_approvable(self):
        for edit in ({'kit_revision': 'b' * 40}, {'expires_at': '2026-11-17T11:00:00+00:00'}):
            objects, raw = evidence(self.env, review_edit=edit)
            with self.subTest(edit=edit), self.assertRaises(chain_apply.ApplyRefused) as caught:
                self.prepare(objects, raw)
            self.assertEqual(str(caught.exception), 'approval')
        already = {'stages': {'capacity': {'approved': True, 'plan_path': '/p', 'plan_sha256': sha(b'binary-plan'),
                                           'plan_json_sha256': sha(b'{"resource_changes": []}')}}}
        objects, raw = evidence(self.env, review_edit=already)
        with self.assertRaises(chain_apply.ApplyRefused) as caught:
            self.prepare(objects, raw)
        self.assertEqual(str(caught.exception), 'approval')


class LifecycleDispatcherTests(unittest.TestCase):
    setUp = ApplyTests.setUp
    prepare = ApplyTests.prepare

    def test_real_apply_dispatch_and_machines_guard_accept_pause_and_resume(self):
        import copy
        from unittest.mock import patch
        import profile_capacity

        inventory = {'hosts': {
            self.env + '-main-support-1': {
                'id': 'i-' + '1' * 17, 'private_ip': '10.30.1.2',
                'data_disks': {'data': {'volume_id': 'vol-' + '1' * 17}},
            },
            self.env + '-main-control-1': {
                'id': 'i-' + '2' * 17, 'private_ip': '10.30.1.1',
                'data_disks': {'data': {'volume_id': 'vol-' + '2' * 17}},
            },
        }}
        expected_ids = sorted(row['id'] for row in inventory['hosts'].values())
        retained = {row['id']: [disk['volume_id'] for disk in row['data_disks'].values()]
                    for row in inventory['hosts'].values()}

        class Commands:
            environment = self.env

            def __init__(self):
                self.invocations = []

            def invoke(self, phase, command, **kwargs):
                self.invocations.append((phase, command))
                return b''

        def instance(host, state):
            return {
                'InstanceId': host['id'], 'PrivateIpAddress': host['private_ip'],
                'State': {'Name': state},
                'Tags': [{'Key': key, 'Value': value} for key, value in {
                    'created-by-sandbox-kit': 'true',
                    'sandbox-kit-environment': self.env + '-sandbox-kit',
                    'KitEnvironment': self.env,
                }.items()],
                'BlockDeviceMappings': [{'Ebs': {'VolumeId': volume}}
                                        for volume in retained[host['id']]],
            }

        for action in ('pause', 'resume'):
            with self.subTest(action=action):
                Chain.transitions, Chain.stages = [], {action: [['planned']]}
                objects, raw = evidence(self.env, lifecycle_action=action, evidence_stage=action)
                result, written = self.prepare(objects, raw, action=action, stage=action, review_stage='capacity')
                approved = json.loads(written['approved-stage.json'])['stages']['capacity']
                self.assertEqual(approved['capacity_lifecycle_authorized'], action)
                self.assertFalse(approved['capacity_apply_allowed'])
                self.assertEqual(approved['authorization_id'], 'chain-1')
                approved.update(
                    bound_files=[],
                    inventory={'path': 'inventory.json', 'sha256': 'a' * 64},
                    retained_volumes=retained,
                )

                initial_state = 'running' if action == 'pause' else 'stopped'
                target_state = 'stopped' if action == 'pause' else 'running'
                instances = [instance(host, initial_state) for host in inventory['hosts'].values()]
                commands = Commands()

                def aws_stub(_commands, _phase, _service, operation, *args):
                    if operation == 'describe-instances':
                        return {'Reservations': [{'Instances': copy.deepcopy(instances)}]}
                    self.assertIn(operation, ('stop-instances', 'start-instances'))
                    next_state = 'stopped' if operation == 'stop-instances' else 'running'
                    for row in instances:
                        if operation == 'stop-instances' or row['InstanceId'] in args[-2:]:
                            row['State']['Name'] = next_state
                    return {}

                with patch('profile_capacity.read_bound', return_value=json.dumps(inventory).encode()), \
                     patch('profile_cluster.verify_inventory', return_value=inventory['hosts']), \
                     patch('reference_capacity.aws', side_effect=aws_stub):
                    outcome = profile_capacity.lifecycle(action, approved, commands)

                self.assertEqual(outcome['action'], action)
                self.assertEqual(sorted(outcome['retained_volumes']), expected_ids)
                self.assertTrue(all(row['State']['Name'] == target_state for row in instances))
                self.assertEqual(sum(phase.startswith('lifecycle-wait-') for phase, _ in commands.invocations),
                                 1 if action == 'pause' else 2)
                self.assertFalse(outcome['runtime_accepted'])


class ApplyBudgetTests(unittest.TestCase):
    def test_only_the_mosip_stage_gets_the_long_apply_budget_and_never_a_shorter_one(self):
        for stage, planned, expected in (('mosip', 6000, 10800), ('mosip', 20000, 20000), ('platform', 6000, 6000), ('observation', 6000, 6000), ('capacity', 6000, 6000)):
            approved = chain_apply.with_apply_budget({'stages': {stage: {'apply_timeout_seconds': planned}}}, stage)
            self.assertEqual(approved['stages'][stage]['apply_timeout_seconds'], expected, stage)


class SealedBundleTests(unittest.TestCase):
    """A stage whose review carries files (the platform stage) restores its sealed bundle before approval."""

    def test_the_sealed_bundle_is_restored_and_the_platform_approval_never_allows_capacity(self):
        import chain_plan_evidence
        import chain_stage_output
        import hosts_review_runner
        Chain.transitions, Chain.stages = [], {}
        config = ke.load()
        env = next(e for e, v in config['environments'].items() if v['profile'] == 'hackathon')
        registered = ke.environment(env, config)
        record = dispatch.build_authorization(
            environment=env, lifecycle_scope='rehearsal-and-teardown', actor='operator',
            repository=config['github']['repository'], ref='refs/heads/' + config['github']['branch'], commit=SHA,
            run_id='1', config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(), lock_digests=dispatch._lock_digests(KIT),
            profile=registered['profile'], capabilities=dispatch._capabilities(env, config), now=NOW)
        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/' + config['github']['branch'],
                   'sha': SHA, 'actor': 'operator', 'triggering_actor': 'operator'}
        store = StoreWith(record, {})
        binary, document = b'platform-plan', b'{"resource_changes": []}'
        candidate = {'approved': False, 'plan_path': '/p/prepared.tfplan', 'plan_sha256': sha(binary),
                     'plan_json_sha256': sha(document), 'capacity_apply_allowed': False}
        proposed = {'kit_revision': SHA, 'expires_at': '2026-11-18T00:00:00+00:00', 'environment': env,
                    'stages': {'platform': candidate}}
        with tempfile.TemporaryDirectory() as work, tempfile.TemporaryDirectory() as seal:
            Path(work, 'prepared.tfplan').write_bytes(binary)
            Path(work, 'prepared-plan.json').write_bytes(document)
            Path(work, 'proposed-stage.json').write_text(json.dumps(proposed))
            chain_plan_evidence.retain(env, 'chain-1', 'platform', 1, work, store=store, state_factory=Chain,
                                       review_stage='platform')
            Path(seal, 'src').mkdir()
            Path(seal, 'src/main.tfvars.json').write_bytes(b'{"a": 1}')
            sealed = hosts_review_runner.archive(Path(seal, 'src'))
            Path(seal, 'stage.json').write_bytes(b'{}')
            Path(seal, 'bundle.tar').write_bytes(sealed)
            chain_stage_output.retain(env, 'chain-1', 'platform', 'plan', 1, seal, ['bundle.tar', 'stage.json'], store=store)
        Chain.transitions, Chain.stages = [], {'platform': [['planned']]}
        root, out = Path(tempfile.mkdtemp()).resolve() / 'bundle', Path(tempfile.mkdtemp()).resolve() / 'work'
        result = chain_apply.prepare(
            env, 'chain-1', 'platform', sha(json.dumps(proposed).encode()), sha(binary), NOW, out, actions=actions, now=NOW,
            config=config, store=store, state_factory=Chain, ownership=Owner(), claims=Claims(), review_stage='platform',
            bundle_sha256=sha(sealed), bundle_root=root)
        self.assertEqual((root / 'main.tfvars.json').read_bytes(), b'{"a": 1}')
        approved = json.loads((out / 'approved-stage.json').read_bytes())['stages']['platform']
        self.assertEqual((approved['approved'], approved['authorization_id'], approved['capacity_apply_allowed']),
                         (True, 'chain-1', False))
        self.assertEqual([t[1]['status'] for t in Chain.transitions], ['authorized', 'applying'])
        self.assertEqual(result['attempt'], 1)
        with self.assertRaises(chain_apply.ApplyRefused) as caught:
            Chain.transitions, Chain.stages = [], {'platform': [['planned']]}
            chain_apply.prepare(env, 'chain-1', 'platform', sha(json.dumps(proposed).encode()), sha(binary), NOW,
                                Path(tempfile.mkdtemp()).resolve() / 'w2', actions=actions, now=NOW, config=config,
                                store=store, state_factory=Chain, ownership=Owner(), claims=Claims(), review_stage='platform',
                                bundle_sha256='0' * 64, bundle_root=Path(tempfile.mkdtemp()).resolve() / 'b2')
        self.assertEqual(str(caught.exception), 'bundle')


class MarkTests(unittest.TestCase):
    def test_only_apply_progress_and_outcome_statuses_can_be_recorded(self):
        import chain_mark
        Chain.transitions = []
        store = StoreWith({}, {})
        chain_mark.mark('e', 'chain-1', 'capacity', 1, 'applied', store=store, state_factory=Chain)
        self.assertEqual(Chain.transitions[0][1]['status'], 'applied')
        for bad in ('planned', 'authorized', 'expired'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                chain_mark.mark('e', 'chain-1', 'capacity', 1, bad, store=store, state_factory=Chain)


if __name__ == '__main__':
    unittest.main()

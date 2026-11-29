"""Tests for hosts bootstrap preparation: gate first, then verified restores, then the only approval."""
import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache
import chain_authorization_dispatch as dispatch
import chain_stage_output
import hosts_apply
import hosts_review_runner
import kit_environments as ke
import review_preparation
from test_chain_gate import Chain, Claims, Owner

NOW = dt.datetime(2026, 11, 17, 12, 0, tzinfo=dt.timezone.utc)
SHA = 'a' * 40
BUNDLE = review_preparation.BUNDLE
ART = b'artifact-bytes'
ART_SHA = hashlib.sha256(ART).hexdigest()


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Client:
    def __init__(self):
        self.objects = {}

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

    def __init__(self, record):
        self.record, self.client = record, Client()

    def read(self, authorization_id):
        return self.record, 'v', 'd'


def host_review():
    return {'approved': False, 'execution_authorization_id': None}


def prepared_review(env):
    review_file = json.dumps(host_review(), indent=2) + '\n'
    return {'environment': env, 'kit_revision': SHA, 'expires_at': '2026-11-18T00:00:00+00:00',
            'stages': {'hosts': {'approved': False, 'capacity_apply_allowed': False,
                                 'host_bootstrap': {'review': {'path': BUNDLE + 'host-review.json', 'sha256': sha(review_file.encode())}},
                                 'bound_files': [{'path': BUNDLE + 'host-review.json', 'sha256': sha(review_file.encode()), 'private': True},
                                                 {'path': BUNDLE + 'artifacts/rke2/install.sh', 'sha256': ART_SHA, 'private': False}]}}}, review_file


class HostsApplyTests(unittest.TestCase):
    def setUp(self):
        Chain.transitions, Chain.stages = [], {'hosts': [['planned']]}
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
        self.review, review_file = prepared_review(self.env)
        self.store = StoreWith(self.record)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'host-review.json').write_text(review_file)
            (root / 'ssh-key').write_bytes(b'PRIVATE KEY')
            (root / 'stage.json').write_bytes((json.dumps(self.review, indent=2) + '\n').encode())
            self.sealed = hosts_review_runner.archive(root)
            self.stage_json = (root / 'stage.json').read_bytes()
        out = Path(tempfile.mkdtemp())
        (out / 'bundle.tar').write_bytes(self.sealed)
        (out / 'stage.json').write_bytes(self.stage_json)
        chain_stage_output.retain(self.env, 'chain-1', 'hosts', 'plan', 1, out, ['bundle.tar', 'stage.json'], store=self.store)
        self.store.client.objects[artifact_cache.object_key(self.env, ART_SHA)] = ART
        self.dirs = []

    def prepare(self, owner=None, claims=None, actions=None, approve=None, bundle_sha=None):
        root, work = Path(tempfile.mkdtemp()).resolve() / 'bundle', Path(tempfile.mkdtemp()).resolve() / 'work'
        self.root, self.work = root, work
        kwargs = {'approve': approve} if approve else {}
        return hosts_apply.prepare(
            self.env, 'chain-1', 1, sha(self.stage_json), bundle_sha or sha(self.sealed), NOW, root, work,
            actions=actions or self.actions, now=NOW, config=self.config, store=self.store, state_factory=Chain,
            ownership=owner or Owner(), claims=claims or Claims(), **kwargs)

    def test_claims_then_restores_verified_files_and_writes_the_approved_review(self):
        claims = Claims()
        result = self.prepare(claims=claims)
        self.assertEqual(len(claims.claimed), 1)
        self.assertEqual([t[1]['status'] for t in Chain.transitions], ['authorized', 'applying'])
        self.assertEqual((self.root / 'ssh-key').read_bytes(), b'PRIVATE KEY')
        self.assertEqual((self.root / 'artifacts/rke2/install.sh').read_bytes(), ART)
        approved = json.loads((self.work / 'approved-stage.json').read_bytes())
        stage = approved['stages']['hosts']
        self.assertEqual((stage['approved'], stage['authorization_id'], stage['capacity_apply_allowed']), (True, 'chain-1', False))
        host = json.loads((self.root / 'host-review.json').read_bytes())
        self.assertEqual((host['approved'], host['execution_authorization_id']), (True, 'chain-1'))
        self.assertEqual(result['approved_review_sha256'], sha((self.work / 'approved-stage.json').read_bytes()))
        row = next(r for r in stage['bound_files'] if r['path'].endswith('host-review.json'))
        self.assertEqual(row['sha256'], sha((self.root / 'host-review.json').read_bytes()))   # the approval is rebound

    def test_a_refused_gate_restores_nothing(self):
        for kwargs in ({'actions': {**self.actions, 'actor': 'intruder'}}, {'owner': Owner(fail=True)}):
            Chain.transitions = []
            with self.subTest(kwargs=list(kwargs)), self.assertRaises(hosts_apply.HostsApplyRefused) as caught:
                self.prepare(**kwargs)
            self.assertEqual(str(caught.exception), 'gate')
            self.assertFalse(self.root.exists())
            self.assertEqual(Chain.transitions, [])

    def test_a_bundle_that_is_not_the_reviewed_one_is_refused_before_anything_is_written(self):
        with self.assertRaises(hosts_apply.HostsApplyRefused) as caught:
            self.prepare(bundle_sha='0' * 64)
        self.assertEqual(str(caught.exception), 'evidence')   # caught after the claim, before anything is extracted
        self.assertFalse(self.root.exists())
        self.assertNotIn('applying', [t[1]['status'] for t in Chain.transitions])

    def test_a_tampered_retained_bundle_or_artifact_is_never_marked_applying(self):
        prefix = 'environments/%s/chains/chain-1/hosts/plan/1/' % self.env
        self.store.client.objects[prefix + 'bundle.tar'] = b'tampered'
        with self.assertRaises(hosts_apply.HostsApplyRefused) as caught:
            self.prepare()
        self.assertEqual(str(caught.exception), 'evidence')
        self.assertNotIn('applying', [t[1]['status'] for t in Chain.transitions])

    def test_a_tampered_cached_artifact_is_refused_on_consumption(self):
        self.store.client.objects[artifact_cache.object_key(self.env, ART_SHA)] = b'tampered'
        with self.assertRaises(hosts_apply.HostsApplyRefused) as caught:
            self.prepare()
        self.assertEqual(str(caught.exception), 'restore')
        self.assertNotIn('applying', [t[1]['status'] for t in Chain.transitions])

    def test_an_inspection_is_gated_as_a_read_only_verify_claims_nothing_and_moves_no_attempt(self):
        Chain.stages = {'hosts': [['planned', 'authorized', 'applying', 'applied']]}
        claims = Claims()
        root, work = Path(tempfile.mkdtemp()).resolve() / 'bundle', Path(tempfile.mkdtemp()).resolve() / 'work'
        result = hosts_apply.prepare(
            self.env, 'chain-1', 1, sha(self.stage_json), sha(self.sealed), NOW, root, work, actions=self.actions,
            now=NOW, config=self.config, store=self.store, state_factory=Chain, ownership=Owner(), claims=claims,
            action='inspect')
        self.assertEqual((claims.claimed, Chain.transitions), ([], []))
        self.assertTrue((work / 'approved-stage.json').exists())
        self.assertEqual(result['attempt'], 1)

    def test_an_inspection_still_needs_the_authorized_actor_and_ownership(self):
        for kwargs in ({'actions': {**self.actions, 'actor': 'intruder'}}, {'ownership': Owner(fail=True)}):
            root, work = Path(tempfile.mkdtemp()).resolve() / 'bundle', Path(tempfile.mkdtemp()).resolve() / 'work'
            base = dict(actions=self.actions, ownership=Owner())
            base.update(kwargs)
            with self.subTest(kwargs=list(kwargs)), self.assertRaises(hosts_apply.HostsApplyRefused) as caught:
                hosts_apply.prepare(self.env, 'chain-1', 1, sha(self.stage_json), sha(self.sealed), NOW, root, work,
                                    now=NOW, config=self.config, store=self.store, state_factory=Chain,
                                    claims=Claims(), action='inspect', **base)
            self.assertEqual(str(caught.exception), 'gate')
            self.assertFalse(root.exists())

    def test_the_archive_extractor_refuses_unsafe_members(self):
        def tar_with(name, kind=tarfile.REGTYPE, data=b'x'):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode='w') as tar:
                info = tarfile.TarInfo(name)
                info.type, info.size = kind, (len(data) if kind == tarfile.REGTYPE else 0)
                if kind == tarfile.SYMTYPE:
                    info.linkname = '/etc/passwd'
                tar.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
            return buffer.getvalue()
        for blob in (tar_with('/abs'), tar_with('../escape'), tar_with('a/../../b'), tar_with('link', tarfile.SYMTYPE)):
            with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
                hosts_apply.extract(blob, directory)

    def test_only_an_unexpired_unapproved_hosts_review_at_this_commit_is_approvable(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'host-review.json').write_text(json.dumps(host_review()))
            for edit in ({'kit_revision': 'b' * 40}, {'expires_at': '2026-11-17T11:00:00+00:00'}):
                review = json.loads(json.dumps(self.review))
                review.update(edit)
                with self.subTest(edit=edit), self.assertRaises(ValueError):
                    hosts_apply.approved_review(review, 'chain-1', SHA, NOW, directory)
            review = json.loads(json.dumps(self.review))
            review['stages']['hosts']['approved'] = True
            with self.assertRaises(ValueError):
                hosts_apply.approved_review(review, 'chain-1', SHA, NOW, directory)


if __name__ == '__main__':
    unittest.main()

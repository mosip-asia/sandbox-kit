"""Tests for deriving the machines disposal review from a chain's capacity review."""
import datetime as dt
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import capacity_teardown_review as teardown
import chain_authorization_dispatch as dispatch
import kit_environments as ke
import review_preparation
from test_chain_gate import Chain, Owner, Store
from test_chain_gate_continuation import Bindings, Store as MultiStore
import chain_gate

NOW = dt.datetime(2026, 11, 17, 12, 0, tzinfo=dt.timezone.utc)
SHA = 'a' * 40
BUNDLE = review_preparation.BUNDLE


def capacity_review(env):
    row = {'path': BUNDLE + 'machines.tfvars.json', 'sha256': 'd' * 64, 'private': True}
    source = {'path': '/src/x.py', 'sha256': 'e' * 64, 'private': False}
    return {'environment': env, 'kit_revision': 'old', 'expires_at': '2026-11-17T00:00:00+00:00',
            'stages': {'capacity': {'approved': False, 'capacity_apply_allowed': False, 'tfvars_path': row['path'],
                                    'tfvars_sha256': row['sha256'], 'bound_files': [row, source],
                                    'plan_path': 'x', 'allowed_addresses': ['a']}}}


class TeardownReviewTests(unittest.TestCase):
    def setUp(self):
        Chain.transitions, Chain.stages = [], {}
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
        self.uploads = []

    def build(self, bundle=None, actions=None, owner=None, now=None, store=None, **extra):
        review = json.dumps(capacity_review(self.env), indent=2).encode() if bundle is None else bundle
        digest = hashlib.sha256(review).hexdigest()

        def fetcher(bucket, environment, sha, directory):
            Path(directory, 'stage.json').write_bytes(review)
            Path(directory, 'machines.tfvars.json').write_text('{}')

        def uploader(directory, bucket, environment, sha):
            self.uploads.append((sha, json.loads(Path(directory, 'stage.json').read_bytes()),
                                 sorted(p.name for p in Path(directory).iterdir())))

        return teardown.build(self.env, 'chain-1', digest, actions=actions or self.actions, now=now or NOW, config=self.config,
                              store=store or Store(self.record), state_factory=Chain, ownership=owner or Owner(), **extra,
                              fetcher=fetcher, uploader=uploader, sources=[{'path': '/src/extra.py', 'sha256': 'f' * 64, 'private': False}],
                              disposal_stage=review_preparation.disposal_stage)

    def test_builds_an_unapproved_capacity_only_disposal_review_and_uploads_it_by_digest(self):
        result = self.build()
        sha, review, files = self.uploads[0]
        stage = review['stages']['capacity']
        self.assertEqual(sha, result['review_sha256'])
        self.assertEqual((stage['disposal'], stage['capacity_only'], stage['approved'], stage['capacity_apply_allowed']),
                         (True, True, False, False))
        self.assertEqual((review['kit_revision'], review['expires_at']), (SHA, (NOW + teardown.VALIDITY).isoformat()))
        self.assertNotIn('plan_path', stage)
        self.assertEqual(stage['retained_addresses'], [])
        paths = {row['path'] for row in stage['bound_files']}
        self.assertEqual(paths, {BUNDLE + 'machines.tfvars.json', '/src/extra.py'})
        self.assertEqual(files, ['machines.tfvars.json', 'stage.json'])
        self.assertEqual(result['review_issued_at'], '2026-11-17T12:00:00Z')

    def test_a_refused_gate_or_a_tampered_bundle_uploads_nothing(self):
        for kwargs in ({'actions': {**self.actions, 'actor': 'intruder'}}, {'owner': Owner(fail=True)}):
            with self.subTest(kwargs=list(kwargs)), self.assertRaises(teardown.TeardownReviewFailure) as caught:
                self.build(**kwargs)
            self.assertEqual(str(caught.exception), 'gate')
        digest_of = hashlib.sha256(json.dumps(capacity_review(self.env), indent=2).encode()).hexdigest()
        with self.assertRaises(teardown.TeardownReviewFailure) as caught:
            teardown.build(self.env, 'chain-1', digest_of, actions=self.actions, now=NOW, config=self.config,
                           store=Store(self.record), state_factory=Chain, ownership=Owner(),
                           fetcher=lambda b, e, s, d: Path(d, 'stage.json').write_bytes(b'{}'), uploader=lambda *a: None)
        self.assertEqual(str(caught.exception), 'restore')
        self.assertEqual(self.uploads, [])

    def test_a_non_capacity_or_other_environment_review_is_refused(self):
        other = capacity_review(self.env)
        other['environment'] = 'elsewhere'
        with self.assertRaises(teardown.TeardownReviewFailure) as caught:
            self.build(bundle=json.dumps(other, indent=2).encode())
        self.assertEqual(str(caught.exception), 'review')

    def cleanup_case(self):
        """The setup authorization has expired; the DEV cleanup run has its own fresh authorization and a cleanup binding."""
        late = NOW + dt.timedelta(hours=100)
        sha = 'b' * 40
        fresh = dispatch.build_authorization(
            environment=self.env, lifecycle_scope='rehearsal-and-teardown', actor='operator', repository=self.config['github']['repository'],
            ref='refs/heads/' + self.config['github']['branch'], commit=sha, run_id='7', config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(),
            lock_digests=dispatch._lock_digests(KIT), profile=ke.environment(self.env, self.config)['profile'],
            capabilities=dispatch._capabilities(self.env, self.config), now=late - dt.timedelta(hours=1))
        binding = {'schema': 1, 'mode': 'cleanup', 'environment': self.env, 'chain_id': 'chain-1', 'deployment_generation': 'gen-1', 'setup_revision': SHA,
                   'authorization_id': 'chain-7', 'commit': sha, 'bound_at': '2026-11-21T15:00:00Z', 'session_expires_at': fresh['expires_at']}
        store = MultiStore(self.record, fresh)
        continuation = {'authorization_id': 'chain-7', 'binding_store': Bindings(binding)}
        return late, dict(self.actions, sha=sha), store, continuation

    def test_after_the_setup_authorization_expired_the_review_needs_the_cleanup_binding_and_then_works(self):
        late, actions, store, continuation = self.cleanup_case()
        with mock.patch.object(chain_gate, 'continuation_from_environment', return_value=None):
            with self.assertRaises(teardown.TeardownReviewFailure) as caught:
                self.build(now=late, actions=actions, store=store)
            self.assertEqual(str(caught.exception), 'gate')              # the expired setup authorization alone is refused, as the finish workflow says
            self.assertEqual(self.uploads, [])
            result = self.build(now=late, actions=actions, store=store, continuation=continuation)
        self.assertEqual(result['stage'], 'teardown')
        self.assertEqual(len(self.uploads), 1)

    def test_the_environment_supplies_the_continuation_when_the_cleanup_workflow_sets_it(self):
        late, actions, store, continuation = self.cleanup_case()
        with mock.patch.object(chain_gate, 'continuation_from_environment', return_value=continuation) as supplied:
            result = self.build(now=late, actions=actions, store=store)
        self.assertEqual(result['stage'], 'teardown')
        self.assertEqual(supplied.call_count, 1)

    def test_a_cleanup_binding_cannot_be_used_for_another_stage_through_this_review(self):
        late, actions, store, continuation = self.cleanup_case()
        continuation['binding_store'] = Bindings(dict(continuation['binding_store'].bindings['chain-7'], chain_id='chain-9'))
        with mock.patch.object(chain_gate, 'continuation_from_environment', return_value=None):
            with self.assertRaises(teardown.TeardownReviewFailure):
                self.build(now=late, actions=actions, store=store, continuation=continuation)
        self.assertEqual(self.uploads, [])


if __name__ == '__main__':
    unittest.main()

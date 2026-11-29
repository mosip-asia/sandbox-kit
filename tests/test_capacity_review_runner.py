"""Tests for the runner-side capacity review build."""
import datetime as dt
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import capacity_review_runner as runner
import chain_authorization_dispatch as dispatch
import chain_ownership
import kit_environments as ke
from test_chain_gate import Chain, Claims, Owner, Store

NOW = dt.datetime(2026, 11, 17, 12, 0, tzinfo=dt.timezone.utc)
SHA = 'a' * 40


class SecretStore:
    def __init__(self, *args, **kwargs):
        self.args = args


class RunnerTests(unittest.TestCase):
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
        self.calls = []

    def build(self, actions=None, owner=None, fail_at=None):
        def prepare(environment, config, secrets, session, subnet_key, output, *, protected_bucket, deployment_generation):
            self.calls.append(('prepare', deployment_generation, subnet_key, protected_bucket))
            if fail_at == 'prepare':
                raise ValueError('boom')
            Path(output).write_text('{}')

        def write(environment, tfvars, output, revision, now):
            self.calls.append(('write', revision))
            Path(output).mkdir()
            (Path(output) / 'stage.json').write_text(json.dumps({'stages': {'capacity': {'bound_files': []}}}))
            return 'b' * 64

        def rebind(review):
            self.calls.append(('rebind',))
            review['stages']['capacity']['bound_files'].append({'path': 'source'})
            return review

        def uploader(directory, bucket, environment, sha):
            self.calls.append(('upload', bucket, environment, sha))

        return runner.build(self.env, 'chain-1', actions=actions or self.actions, now=NOW, config=self.config,
                            store=Store(self.record), state_factory=Chain, ownership=owner or Owner(),
                            secret_factory=SecretStore, session=object(), prepare=prepare, write=write,
                            rebind=rebind, uploader=uploader)

    def test_builds_uploads_and_reports_only_the_digest_and_time(self):
        result = self.build()
        self.assertEqual({k: v for k, v in result.items() if k != 'review_sha256'},
                         {'chain_id': 'chain-1', 'stage': 'capacity', 'attempt': 1,
                          'review_issued_at': '2026-11-17T12:00:00Z'})
        self.assertEqual([c[0] for c in self.calls], ['prepare', 'write', 'rebind', 'upload'])
        self.assertEqual(self.calls[0][1:3], ('gen-1', '0'))
        self.assertEqual(self.calls[1], ('write', SHA))
        self.assertEqual(self.calls[3][:3], ('upload', self.config['aws']['state_bucket'], self.env))
        self.assertEqual(self.calls[3][3], result['review_sha256'])
        self.assertNotEqual(result['review_sha256'], 'b' * 64)  # the digest is of the rebound review, not the template

    def test_a_refused_gate_builds_nothing(self):
        for kwargs in ({'actions': {**self.actions, 'actor': 'intruder'}}, {'owner': Owner(fail=True)}):
            self.calls = []
            with self.subTest(kwargs=list(kwargs)), self.assertRaises(runner.ReviewFailure) as caught:
                self.build(**kwargs)
            self.assertEqual(str(caught.exception), 'gate')
            self.assertEqual(self.calls, [])

    def test_a_failure_names_only_the_phase_and_uploads_nothing(self):
        with self.assertRaises(runner.ReviewFailure) as caught:
            self.build(fail_at='prepare')
        self.assertEqual(str(caught.exception), 'machine_inputs')
        self.assertNotIn('upload', [c[0] for c in self.calls])

    def test_a_new_attempt_follows_a_failed_one(self):
        Chain.stages = {'capacity': [['planned', 'failed']]}
        self.assertEqual(self.build()['attempt'], 2)


if __name__ == '__main__':
    unittest.main()

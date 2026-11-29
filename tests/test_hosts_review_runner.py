"""Tests for the runner-side hosts review build."""
import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import hosts_review_runner as runner
import kit_environments as ke
from test_chain_gate import Chain, Owner, Store

NOW = dt.datetime(2026, 11, 17, 12, 0, tzinfo=dt.timezone.utc)
SHA = 'a' * 40
SSH = b'-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n'
CRT = b'-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'
KEY = b'-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n'


class Secrets:
    def __init__(self, *args, **kwargs):
        self.args = args

    def read(self, name):
        assert name == 'ssh-private-key'
        return SSH, 'v1'


class HostsReviewTests(unittest.TestCase):
    def setUp(self):
        Chain.transitions, Chain.stages = [], {'capacity': [['planned', 'authorized', 'applying', 'applied']]}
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
        self.retained, self.prepared = [], []

    def build(self, actions=None, owner=None, fail=None, tls_value=None, lock_reader=None, artifact_checker=None):
        def prepare(review, bundle, fetch, now):
            self.prepared.append(sorted(p.relative_to(bundle).as_posix() for p in Path(bundle).rglob('*') if p.is_file()))
            fetch('foundation-inventory.json', Path(bundle) / 'inventory.json')
            review['stages']['hosts']['prepared'] = True
            return review

        def retainer(environment, chain_id, stage, action, attempt, work, names, *, store):
            self.retained.append((stage, action, attempt, {n: (Path(work) / n).read_bytes() for n in names}))

        def tfvars(bucket, environment, sha):
            if fail == 'inputs':
                raise ValueError('boom')
            return json.dumps({'foundation': {'vpc_id': 'vpc-0123456789abcdef0'}}).encode()

        return runner.build(
            self.env, 'chain-1', 1, 'c' * 64, actions=actions or self.actions, now=NOW, config=self.config,
            store=Store(self.record), state_factory=Chain, ownership=owner or Owner(), secret_factory=Secrets,
            tls_reader=lambda: tls_value if tls_value is not None else (CRT, KEY),
            inventory_reader=lambda: b'{"hosts": {}}', tfvars_reader=tfvars,
            prepare=prepare, retainer=retainer, lock_reader=lock_reader, artifact_checker=artifact_checker)

    def use_reference(self):
        self.env = next(e for e, v in self.config['environments'].items() if v['profile'] == 'rdi-reference')
        registered = ke.environment(self.env, self.config)
        self.record = dispatch.build_authorization(
            environment=self.env, lifecycle_scope='rehearsal-and-teardown', actor='operator',
            repository=self.config['github']['repository'], ref='refs/heads/' + self.config['github']['branch'],
            commit=SHA, run_id='1', config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(),
            lock_digests=dispatch._lock_digests(KIT), profile=registered['profile'],
            capabilities=dispatch._capabilities(self.env, self.config), now=NOW)

    def reference_fixtures(self):
        artifacts = {'os/a.deb': b'package', 'csi.tgz': b'chart', 'rke2/install.sh': b'#!/bin/sh\n'}
        lock = {'foundation_test': {'artifact_hashes': {
            name: hashlib.sha256(raw).hexdigest() for name, raw in artifacts.items()}}}
        by_digest = {hashlib.sha256(raw).hexdigest(): raw for raw in artifacts.values()}
        tls = {'tls/main.crt': CRT, 'tls/main.key': KEY, 'tls/observ.crt': CRT + b'observ',
               'tls/observ.key': KEY + b'observ'}
        return lock, by_digest, tls

    def test_reference_profile_checks_every_locked_artifact_is_cached_and_builds_the_reference_review(self):
        self.use_reference()
        lock, cached, tls = self.reference_fixtures()
        checked = []

        def check(digest):
            checked.append(digest)
            return len(cached[digest])

        result = self.build(tls_value=tls, lock_reader=lambda: lock, artifact_checker=check)
        self.assertEqual(result['stage'], 'hosts')
        self.assertEqual(set(checked), set(lock['foundation_test']['artifact_hashes'].values()))
        stage_json = self.retained[0][3]['stage.json']
        for secret in (b'BBBB', b'AAAA'):
            self.assertNotIn(secret, stage_json)
        with tarfile.open(fileobj=io.BytesIO(self.retained[0][3]['bundle.tar'])) as bundle:
            host_review = json.loads(bundle.extractfile('host-review.json').read())
            self.assertEqual(set(host_review['material_hashes']), set(tls))
            self.assertEqual(host_review['vpc_id'], 'vpc-0123456789abcdef0')
            domain = ke.environment(self.env, self.config)['domain']
            # The reference profile's public hosts are the manually orchestrated chain's list: Main IAM is NOT among them (it is served by the internal gateway).
            self.assertEqual(host_review['main_public_hosts'], sorted(label + '.' + domain for label in runner.REFERENCE_PUBLIC_LABELS))
            self.assertNotIn('iam.' + domain, host_review['main_public_hosts'])
            import reference_chain_builders
            self.assertEqual(tuple(runner.REFERENCE_PUBLIC_LABELS), tuple(reference_chain_builders.PUBLIC_LABELS))
            stage = json.loads(bundle.extractfile('stage.json').read())['stages']['hosts']
        bound = {row['path'].rsplit('reference/', 1)[-1]: row for row in stage['bound_files']}
        artifacts = {path: row for path, row in bound.items() if path.startswith('artifacts/')}
        self.assertEqual(len(artifacts), len(lock['foundation_test']['artifact_hashes']))
        self.assertTrue(all(row['private'] is False for row in artifacts.values()))
        # Bound by the locked digest, bytes not carried: the hosts apply places and verifies each one from the cache.
        self.assertEqual({row['sha256'] for row in artifacts.values()}, set(lock['foundation_test']['artifact_hashes'].values()))
        with tarfile.open(fileobj=io.BytesIO(self.retained[0][3]['bundle.tar'])) as sealed:
            self.assertFalse([n for n in sealed.getnames() if n.startswith('artifacts/')])
        self.assertTrue(bound['ssh-key']['private'])
        self.assertTrue(bound['materials/tls/main.key']['private'])

    def test_reference_profile_refuses_a_locked_artifact_that_is_missing_from_the_cache(self):
        self.use_reference()
        lock, cached, tls = self.reference_fixtures()
        gone = next(iter(cached))
        for answer in (None, 0, 'x'):
            with self.subTest(answer=answer), self.assertRaises(runner.HostsReviewFailure) as caught:
                self.build(tls_value=tls, lock_reader=lambda: lock,
                           artifact_checker=lambda digest: answer if digest == gone else len(cached[digest]))
            self.assertEqual(str(caught.exception), 'review')
            self.assertIn('missing from the cache', caught.exception.detail)
            self.assertEqual(self.retained, [])

    def test_an_unreadable_cache_check_fails_closed_and_its_message_never_reaches_the_detail(self):
        self.use_reference()
        lock, cached, tls = self.reference_fixtures()

        def check(digest):
            raise PermissionError('AccessDenied: s3://bucket/environments/e/cache/artifacts/%s arn:aws:kms:ap-south-1:1:key/SECRET' % digest)

        with self.assertRaises(runner.HostsReviewFailure) as caught:
            self.build(tls_value=tls, lock_reader=lambda: lock, artifact_checker=check)
        self.assertEqual(str(caught.exception), 'review')
        self.assertIn('could not be checked in the cache', caught.exception.detail)
        self.assertIn('PermissionError', caught.exception.detail)
        for leaked in ('s3://', 'arn:aws', 'SECRET', 'AccessDenied', 'environments/'):
            self.assertNotIn(leaked, caught.exception.detail)
        self.assertEqual(self.retained, [])

    def test_builds_a_sealed_bundle_retains_it_and_records_planned(self):
        result = self.build()
        self.assertEqual((result['stage'], result['attempt']), ('hosts', 1))
        stage, action, attempt, files = self.retained[0]
        self.assertEqual((stage, action, attempt, sorted(files)), ('hosts', 'plan', 1, ['bundle.tar', 'stage.json']))
        self.assertEqual(hashlib.sha256(files['stage.json']).hexdigest(), result['review_sha256'])
        self.assertEqual(hashlib.sha256(files['bundle.tar']).hexdigest(), result['bundle_sha256'])
        names = tarfile.open(fileobj=io.BytesIO(files['bundle.tar'])).getnames()
        self.assertIn('stage.json', names)
        self.assertIn('ssh-key', names)
        self.assertIn('materials/tls/main.key', names)
        etag, transition = Chain.transitions[0]
        self.assertEqual((transition['stage'], transition['status']), ('hosts', 'planned'))
        review = json.loads(files['stage.json'])
        self.assertTrue(review['stages']['hosts']['prepared'])
        with tarfile.open(fileobj=io.BytesIO(files['bundle.tar'])) as bundle:
            host_review = json.loads(bundle.extractfile('host-review.json').read())
        self.assertIn('admin.' + ke.environment(self.env, self.config)['domain'], host_review['main_public_hosts'])
        self.assertIn('prereg.' + ke.environment(self.env, self.config)['domain'], host_review['main_public_hosts'])
        self.assertIn('iam.' + ke.environment(self.env, self.config)['domain'], host_review['main_public_hosts'])

    def test_the_review_binds_every_locked_artifact_by_digest_without_carrying_the_bytes(self):
        self.build()
        lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        review = json.loads(self.retained[0][3]['stage.json'])
        rows = {r['path']: r for r in review['stages']['hosts']['bound_files']}
        artifacts = {p: r for p, r in rows.items() if '/artifacts/' in p}
        self.assertEqual(len(artifacts), len(lock['foundation_test']['artifact_hashes']))
        self.assertTrue(all(not r['private'] for r in artifacts.values()))
        self.assertFalse(any(n.startswith('artifacts/') for n in self.prepared[0]))   # no artifact bytes in the bundle

    def test_the_private_material_never_appears_in_the_stage_json(self):
        self.build()
        raw = self.retained[0][3]['stage.json']
        for secret in (b'BBBB', b'AAAA'):
            self.assertNotIn(secret, raw)

    def test_a_refused_gate_reads_and_retains_nothing(self):
        for kwargs in ({'actions': {**self.actions, 'actor': 'intruder'}}, {'owner': Owner(fail=True)}):
            with self.subTest(kwargs=list(kwargs)), self.assertRaises(runner.HostsReviewFailure) as caught:
                self.build(**kwargs)
            self.assertEqual(str(caught.exception), 'gate')
        self.assertEqual((self.retained, Chain.transitions), ([], []))

    def test_an_input_failure_names_only_the_phase_and_retains_nothing(self):
        with self.assertRaises(runner.HostsReviewFailure) as caught:
            self.build(fail='inputs')
        self.assertEqual(str(caught.exception), 'inputs')
        self.assertEqual((self.retained, Chain.transitions), ([], []))

    def test_a_second_attempt_follows_a_failed_one(self):
        Chain.stages = {'hosts': [['planned', 'failed']]}
        self.assertEqual(self.build()['attempt'], 2)


if __name__ == '__main__':
    unittest.main()

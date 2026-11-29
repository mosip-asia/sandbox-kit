"""The sealed hosts bundle is retained in, and restored from, the encrypted store for every profile.

Regression for chain 44921595018 (sandboxkit): the reference hosts review carried the bytes of all 267 locked artifacts (1.012 GiB
together) inside `bundle.tar`, and `chain_stage_output.retain` refuses any file over MAX_BYTES (1 GiB), so the review failed with
`OutputFailure: inputs`. The apply already places every bound artifact from the artifact cache by digest and verifies it as it is
consumed, so the bytes need not travel in the bundle. These tests use the real runner, the real retain and read, and the real restore
against a store that behaves like S3 (write once, SSE-KMS, read back), with the limit scaled down so the old behaviour fails.
"""
import copy
import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache
import chain_authorization_dispatch as dispatch
import chain_stage_output
import hosts_apply
import hosts_review_runner as runner
import kit_environments as ke
import reference_template as rt
import review_preparation
from test_chain_gate import Chain, Owner, Store

NOW = dt.datetime(2026, 11, 17, 12, 0, tzinfo=dt.timezone.utc)
SHA = 'a' * 40
SSH = b'-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n'
CRT = b'-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'
KEY = b'-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n'
LIMIT = 100_000                 # scaled-down MAX_BYTES; the fixtures' artifacts total 3 x 60,000 bytes, like 1.012 GiB against 1 GiB
KMS = 'arn:aws:kms:ap-south-1:123456789012:key/k'


class FakeS3:
    """Write-once, SSE-KMS objects with read-back, the way the protected store behaves."""
    def __init__(self):
        self.objects, self.puts = {}, []

    def put_object(self, *, Bucket, ExpectedBucketOwner, Key, Body, IfNoneMatch=None, ServerSideEncryption=None, SSEKMSKeyId=None, **_):
        if IfNoneMatch == '*' and Key in self.objects:
            raise RuntimeError('PreconditionFailed')
        assert ServerSideEncryption == 'aws:kms' and SSEKMSKeyId == KMS
        self.objects[Key] = bytes(Body)
        self.puts.append((Key, len(Body)))
        return {}

    def head_object(self, *, Bucket, ExpectedBucketOwner, Key):
        body = self.objects[Key]
        return {'ContentLength': len(body), 'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': KMS, 'ETag': '"e"', 'VersionId': 'v1'}

    def get_object(self, *, Bucket, ExpectedBucketOwner, Key):
        return {'Body': io.BytesIO(self.objects[Key])}


class RealStore(Store):
    def __init__(self, record):
        super().__init__(record)
        self.client = FakeS3()


ARTIFACTS = {'os/a.deb': b'a' * 60_000, 'csi.tgz': b'c' * 60_000, 'rke2/install.sh': b'#!/bin/sh\n' + b'x' * 59_990}
LOCK = {'foundation_test': {'artifact_hashes': {name: hashlib.sha256(raw).hexdigest() for name, raw in ARTIFACTS.items()}}}
TLS = {'tls/main.crt': CRT, 'tls/main.key': KEY, 'tls/observ.crt': CRT + b'o', 'tls/observ.key': KEY + b'o'}


class Secrets:
    def __init__(self, *args, **kwargs):
        pass

    def read(self, name):
        return SSH, 'v1'


class HostsBundleRetention(unittest.TestCase):
    def setUp(self):
        Chain.transitions, Chain.stages = [], {'capacity': [['planned', 'authorized', 'applying', 'applied']]}
        self.config = ke.load()
        self.actions = {'repository': self.config['github']['repository'], 'ref': 'refs/heads/' + self.config['github']['branch'],
                        'sha': SHA, 'actor': 'operator', 'triggering_actor': 'operator'}

    def environment(self, profile):
        env = next(e for e, v in self.config['environments'].items() if v['profile'] == profile)
        registered = ke.environment(env, self.config)
        record = dispatch.build_authorization(
            environment=env, lifecycle_scope='rehearsal-and-teardown', actor='operator', repository=self.config['github']['repository'],
            ref=self.actions['ref'], commit=SHA, run_id='1', config_bytes=(KIT / 'sandbox-kit.config.json').read_bytes(),
            lock_digests=dispatch._lock_digests(KIT), profile=registered['profile'],
            capabilities=dispatch._capabilities(env, self.config), now=NOW)
        return env, record

    def build(self, profile, **overrides):
        env, record = self.environment(profile)
        store = RealStore(record)
        for raw in ARTIFACTS.values():                       # the artifact cache holds each locked artifact under its digest
            store.client.objects[artifact_cache.object_key(env, hashlib.sha256(raw).hexdigest())] = raw
        options = dict(
            actions=self.actions, now=NOW, config=self.config, store=store, state_factory=Chain, ownership=Owner(), secret_factory=Secrets,
            tls_reader=lambda: TLS if profile == 'rdi-reference' else (CRT, KEY), inventory_reader=lambda: b'{"hosts": {}}',
            tfvars_reader=lambda bucket, environment, sha: json.dumps({'foundation': {'vpc_id': 'vpc-0123456789abcdef0'}}).encode(),
            prepare=lambda review, bundle, fetch, now: (fetch('foundation-inventory.json', Path(bundle) / 'inventory.json'), review)[1],
            lock_reader=lambda: copy.deepcopy(LOCK))
        options.update(overrides)
        result = runner.build(env, 'chain-1', 1, 'c' * 64, **options)
        return env, store, result

    def restore(self, env, store, result):
        """What the hosts apply does: read both retained files back, verify them against the manifest, unpack, place the artifacts."""
        sealed = chain_stage_output.read(env, 'chain-1', 'hosts', 'plan', 1, 'bundle.tar', store=store)
        stage_json = chain_stage_output.read(env, 'chain-1', 'hosts', 'plan', 1, 'stage.json', store=store)
        self.assertEqual(hashlib.sha256(sealed).hexdigest(), result['bundle_sha256'])
        self.assertEqual(hashlib.sha256(stage_json).hexdigest(), result['review_sha256'])
        with tempfile.TemporaryDirectory() as directory:
            hosts_apply.extract(sealed, directory)
            review = json.loads(stage_json)
            placed = hosts_apply.restore_artifacts(review, store, env, directory, review_preparation.BUNDLE)
            files = {p.relative_to(directory).as_posix(): p.read_bytes() for p in Path(directory).rglob('*') if p.is_file()}
        return review, placed, files, sealed

    def test_the_bundle_prefix_the_restore_uses_is_the_one_both_profiles_bind_their_artifacts_under(self):
        self.assertEqual(rt.BUNDLE, review_preparation.BUNDLE)

    def test_each_profile_retains_and_restores_the_hosts_bundle_under_the_limit_that_stopped_the_reference_chain(self):
        for profile in ('rdi-reference', 'hackathon'):
            with self.subTest(profile=profile), mock.patch.object(chain_stage_output, 'MAX_BYTES', LIMIT):
                env, store, result = self.build(profile)
                review, placed, files, sealed = self.restore(env, store, result)
                self.assertLess(len(sealed), LIMIT)                                  # the bundle itself is far below the limit
                self.assertEqual(placed, len(ARTIFACTS))                              # every bound artifact was placed from the cache
                for name, raw in ARTIFACTS.items():
                    self.assertEqual(files['artifacts/' + name], raw)
                digests = {r['sha256'] for r in review['stages']['hosts']['bound_files'] if '/artifacts/' in r['path']}
                self.assertEqual(digests, set(LOCK['foundation_test']['artifact_hashes'].values()))
                self.assertTrue(all(key.startswith('environments/%s/chains/chain-1/hosts/plan/1/' % env) for key, _ in store.client.puts
                                    if '/cache/' not in key))
                self.assertTrue(all(size <= LIMIT for key, size in store.client.puts if '/chains/' in key))

    def test_the_old_behaviour_of_carrying_the_artifact_bytes_in_the_bundle_fails_exactly_as_the_chain_did(self):
        env = self.environment('rdi-reference')[0]
        real = rt.hosts_review
        with mock.patch.object(chain_stage_output, 'MAX_BYTES', LIMIT), \
                mock.patch.object(rt, 'hosts_review', lambda *a, **k: real(*a, **dict(k, embed_artifacts=True))), \
                mock.patch.object(rt, 'resolve_artifact', lambda name, sha, directories: ARTIFACTS[name]):
            with self.assertRaises(runner.HostsReviewFailure) as caught:
                self.build('rdi-reference')
        self.assertEqual(str(caught.exception), 'retain')
        self.assertTrue(caught.exception.detail.startswith('OutputFailure: inputs'))
        self.assertIn('file_too_large:bundle.tar:', caught.exception.detail)
        self.assertIn('_bytes_over_the_%d_limit' % LIMIT, caught.exception.detail)

    def test_an_artifact_that_differs_from_its_locked_digest_is_still_refused_when_the_apply_places_it(self):
        env, store, result = self.build('rdi-reference')
        key = artifact_cache.object_key(env, LOCK['foundation_test']['artifact_hashes']['os/a.deb'])
        store.client.objects[key] = b'tampered'
        with self.assertRaisesRegex(ValueError, 'differs from its locked digest'):
            self.restore(env, store, result)

    def test_a_missing_cached_artifact_stops_the_review_before_anything_is_retained(self):
        env, record = self.environment('rdi-reference')
        store = RealStore(record)                                                  # an empty artifact cache
        with self.assertRaises(runner.HostsReviewFailure) as caught:
            runner.build(env, 'chain-1', 1, 'c' * 64, actions=self.actions, now=NOW, config=self.config, store=store, state_factory=Chain,
                         ownership=Owner(), secret_factory=Secrets, tls_reader=lambda: TLS, inventory_reader=lambda: b'{"hosts": {}}',
                         tfvars_reader=lambda *a: json.dumps({'foundation': {'vpc_id': 'vpc-0123456789abcdef0'}}).encode(),
                         lock_reader=lambda: copy.deepcopy(LOCK))
        self.assertEqual(str(caught.exception), 'review')
        self.assertEqual(store.client.puts, [])

    def test_retain_names_the_file_and_the_reason_without_exposing_content(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / 'big.bin').write_bytes(b'SECRET' * ((LIMIT // 6) + 1))
            (work / 'empty.bin').write_bytes(b'')
            store = RealStore(None)
            cases = {('big.bin',): 'file_too_large:big.bin:%d_bytes_over_the_%d_limit' % (6 * ((LIMIT // 6) + 1), LIMIT), ('empty.bin',): 'file_empty:empty.bin',
                     ('missing.bin',): 'file_unreadable:missing.bin:FileNotFoundError', ('.hidden',): 'file_names_not_distinct_and_safe',
                     ('a', 'a'): 'file_names_not_distinct_and_safe'}
            for names, detail in cases.items():
                with self.subTest(names=names), mock.patch.object(chain_stage_output, 'MAX_BYTES', LIMIT), self.assertRaises(chain_stage_output.OutputFailure) as caught:
                    chain_stage_output.retain('e1', 'chain-1', 'hosts', 'plan', 1, work, list(names), store=store)
                self.assertEqual((str(caught.exception), caught.exception.detail), ('inputs', detail))
                self.assertNotIn('SECRET', caught.exception.detail)
            self.assertEqual(store.client.puts, [])                                 # nothing was written for any refused input

    def test_a_file_at_the_limit_is_retained_and_read_back_and_one_byte_over_is_refused_both_ways(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(chain_stage_output, 'MAX_BYTES', LIMIT):
            work = Path(directory)
            (work / 'fits.bin').write_bytes(b'z' * LIMIT)
            (work / 'over.bin').write_bytes(b'z' * (LIMIT + 1))
            store = RealStore(None)
            chain_stage_output.retain('e1', 'chain-1', 'hosts', 'plan', 1, work, ['fits.bin'], store=store)
            self.assertEqual(len(chain_stage_output.read('e1', 'chain-1', 'hosts', 'plan', 1, 'fits.bin', store=store)), LIMIT)
            with self.assertRaises(chain_stage_output.OutputFailure):
                chain_stage_output.retain('e1', 'chain-1', 'hosts', 'plan', 2, work, ['over.bin'], store=store)
            # An over-limit object written some other way is not silently truncated on the way back: the read fails closed.
            prefix = chain_stage_output.chain_stage_interface.evidence_prefix('e1', 'chain-1', 'hosts', 'plan', 3)
            store.client.objects[prefix + 'over.bin'] = b'z' * (LIMIT + 2)
            store.client.objects[prefix + 'output-evidence.json'] = json.dumps(
                {'files': {'over.bin': {'sha256': hashlib.sha256(b'z' * (LIMIT + 2)).hexdigest(), 'bytes': LIMIT + 2}}}).encode()
            with self.assertRaises(ValueError):
                chain_stage_output.read('e1', 'chain-1', 'hosts', 'plan', 3, 'over.bin', store=store)


    def restore_with(self, mutate):
        env, store, result = self.build('rdi-reference')
        mutate(env, store)
        return self.restore(env, store, result)

    def digest_key(self, env, name='os/a.deb'):
        return artifact_cache.object_key(env, LOCK['foundation_test']['artifact_hashes'][name])

    def test_a_missing_unreadable_short_or_changed_cache_object_stops_the_restore_before_anything_is_placed(self):
        def missing(env, store):
            del store.client.objects[self.digest_key(env)]

        def unreadable(env, store):
            original = store.client.get_object
            def get_object(**kw):
                if kw['Key'] == self.digest_key(env):
                    raise PermissionError('AccessDenied for arn:aws:kms:key/secret')
                return original(**kw)
            store.client.get_object = get_object

        def short(env, store):
            store.client.objects[self.digest_key(env)] = ARTIFACTS['os/a.deb'][:-1]

        def changed(env, store):
            raw = bytearray(ARTIFACTS['os/a.deb']); raw[0] ^= 1
            store.client.objects[self.digest_key(env)] = bytes(raw)

        def empty(env, store):
            store.client.objects[self.digest_key(env)] = b''

        for case in (missing, unreadable, short, changed, empty):
            with self.subTest(case=case.__name__), tempfile.TemporaryDirectory() as directory:
                env, store, result = self.build('rdi-reference')
                case(env, store)
                review = json.loads(chain_stage_output.read(env, 'chain-1', 'hosts', 'plan', 1, 'stage.json', store=store))
                with self.assertRaises(Exception):
                    hosts_apply.restore_artifacts(review, store, env, directory, review_preparation.BUNDLE)
                # A refused restore leaves no unverified artifact behind that the digest check had not passed.
                for placed in Path(directory).rglob('*'):
                    if placed.is_file():
                        name = placed.relative_to(Path(directory)).as_posix()[len('artifacts/'):]
                        self.assertEqual(hashlib.sha256(placed.read_bytes()).hexdigest(), LOCK['foundation_test']['artifact_hashes'][name])

    def test_the_restore_refuses_an_artifact_bound_under_a_path_it_would_skip_and_a_short_count(self):
        env, store, result = self.build('rdi-reference')
        review = json.loads(chain_stage_output.read(env, 'chain-1', 'hosts', 'plan', 1, 'stage.json', store=store))
        with tempfile.TemporaryDirectory() as directory:
            odd = copy.deepcopy(review)
            row = next(r for r in odd['stages']['hosts']['bound_files'] if '/artifacts/' in r['path'])
            row['path'] = row['path'].replace('/artifacts/', '/elsewhere/artifacts/')
            with self.assertRaisesRegex(ValueError, 'unexpected path'):
                hosts_apply.restore_artifacts(odd, store, env, directory, review_preparation.BUNDLE)
            self.assertEqual(hosts_apply.restore_artifacts(review, store, env, directory, review_preparation.BUNDLE), len(ARTIFACTS))

    def test_the_failure_detail_is_a_bounded_plain_label_that_never_carries_a_path_or_a_value(self):
        for hostile in ('/etc/shadow', 'token=SECRET value', '../../private/key', 'arn:aws:kms:ap-south-1:1:key/k', 'x' * 300):
            label = chain_stage_output._label(hostile)
            self.assertLessEqual(len(label), 80)
            self.assertNotRegex(label, r'[^A-Za-z0-9_.?-]')
            self.assertNotIn('/', label)                                           # a directory path never appears
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            store = RealStore(None)
            with self.assertRaises(chain_stage_output.OutputFailure) as caught:
                chain_stage_output.retain('e1', 'chain-1', 'hosts', 'plan', 1, work, ['token=SECRET value.bin'], store=store)
            self.assertNotIn('SECRET value', caught.exception.detail)
            self.assertNotIn(directory, caught.exception.detail)                   # never the work directory or any path above the name
            # A non-input failure names only the exception class, never its message (which can hold a bucket, key or ARN).
            bad = RealStore(None)
            bad.client.put_object = lambda **kw: (_ for _ in ()).throw(RuntimeError('arn:aws:kms:ap-south-1:1:key/SECRET'))
            (work / 'f.bin').write_bytes(b'data')
            with self.assertRaises(chain_stage_output.OutputFailure) as caught:
                chain_stage_output.retain('e1', 'chain-1', 'hosts', 'plan', 1, work, ['f.bin'], store=bad)
            self.assertEqual((str(caught.exception), caught.exception.detail), ('upload', 'RuntimeError'))


    def test_only_a_retained_output_failure_contributes_its_detail_to_the_review_failure(self):
        class Other(Exception):
            detail = '/private/path/with/SECRET'
        env, record = self.environment('rdi-reference')
        store = RealStore(record)
        for raw in ARTIFACTS.values():
            store.client.objects[artifact_cache.object_key(env, hashlib.sha256(raw).hexdigest())] = raw
        def boom(*a, **k):
            raise Other('x')
        with self.assertRaises(runner.HostsReviewFailure) as caught:
            runner.build(env, 'chain-1', 1, 'c' * 64, actions=self.actions, now=NOW, config=self.config, store=store, state_factory=Chain,
                         ownership=Owner(), secret_factory=Secrets, tls_reader=lambda: TLS, inventory_reader=lambda: b'{"hosts": {}}',
                         tfvars_reader=lambda *a: json.dumps({'foundation': {'vpc_id': 'vpc-0123456789abcdef0'}}).encode(),
                         lock_reader=lambda: copy.deepcopy(LOCK), prepare=boom)
        self.assertNotIn('SECRET', caught.exception.detail)
        self.assertNotIn('/private/path', caught.exception.detail)


if __name__ == '__main__':
    unittest.main()

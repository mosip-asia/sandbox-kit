import hashlib
import io
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from chain_state_store import ChainStateStore, ConflictError


class S3Error(Exception):
    def __init__(self, code):
        self.response = {'Error': {'Code': code}}


class FakeS3:
    def __init__(self):
        self.key = None
        self.objects = {}
        self.histories = {}
        self.writes = []
        self.versioning = 'Enabled'
        self.race = False

    @property
    def object(self):
        return self.objects.get(self.key)

    @object.setter
    def object(self, value):
        self.objects[self.key] = value

    @property
    def versions(self):
        return self.histories.setdefault(self.key, [])

    @versions.setter
    def versions(self, value):
        self.histories[self.key] = value

    def list_object_versions(self, **kwargs):
        self.key = kwargs['Prefix']
        rows = [] if self.object is None else [{'Key': kwargs['Prefix'], 'VersionId': obj['VersionId'], 'IsLatest': obj is self.object} for obj in reversed(self.versions)]
        return {'Versions': rows, 'DeleteMarkers': getattr(self, 'markers', []), 'IsTruncated': False}

    def get_bucket_versioning(self, **kwargs):
        return {'Status': self.versioning}

    def get_object(self, **kwargs):
        self.key = kwargs['Key']
        if self.object is None:
            raise S3Error('NoSuchKey')
        obj = self.object if 'VersionId' not in kwargs else next((v for v in self.versions if v['VersionId'] == kwargs['VersionId']), None)
        if obj is None:
            raise S3Error('NoSuchVersion')
        return {'Body': io.BytesIO(obj['Body']), 'ETag': obj['ETag'], 'VersionId': obj['VersionId'],
                'ServerSideEncryption': obj['ServerSideEncryption'], 'SSEKMSKeyId': obj['SSEKMSKeyId']}

    def put_object(self, **kwargs):
        self.key = kwargs['Key']
        self.writes.append(kwargs)
        if self.race:
            self.race = False
            raise S3Error('ConditionalRequestConflict')
        if kwargs.get('IfNoneMatch') == '*' and self.object is not None:
            raise S3Error('PreconditionFailed')
        if 'IfMatch' in kwargs and (self.object is None or self.object['ETag'] != kwargs['IfMatch']):
            raise S3Error('PreconditionFailed')
        etag = '"' + hashlib.sha256(kwargs['Body']).hexdigest() + '"'
        version = 'version-' + str(len(self.writes))
        self.object = {**kwargs, 'ETag': etag, 'VersionId': version}
        self.versions.append(self.object)
        return {'ETag': etag, 'VersionId': version}


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.s3 = FakeS3()
        self.key = 'arn:aws:kms:ap-south-1:123456789012:key/test-key'
        self.store = ChainStateStore(self.s3, 'fixture-bucket', '123456789012', self.key, 'sandboxkit', 'chain-1', storage_protection_verifier=lambda: True)
        self.identity = {'chain_id': 'chain-1', 'deployment_generation': 'generation-1', 'revision': 'a' * 40}
        self.etag, self.version = self.store.create(**self.identity)

    def advance(self, status, attempt=1, **identity):
        fields = {**self.identity, **identity}
        self.etag, self.version = self.store.transition(self.etag, **fields, stage='capacity', attempt=attempt, status=status)

    def test_create_and_normal_transitions_are_conditional_and_encrypted(self):
        self.assertEqual(self.s3.writes[0]['IfNoneMatch'], '*')
        self.assertEqual(self.s3.writes[0]['Key'], 'environments/sandboxkit/chains/chain-1/chain-state.json')
        for status in ('planned', 'authorized', 'applying', 'applied', 'verified'):
            self.advance(status)
        state, etag, version = self.store.read()
        self.assertEqual(state['stages']['capacity'], [['planned', 'authorized', 'applying', 'applied', 'verified']])
        self.assertEqual(state['sequence'], 5)
        self.assertEqual((etag, version), (self.etag, self.version))
        for write in self.s3.writes:
            self.assertEqual(write['ServerSideEncryption'], 'aws:kms')
            self.assertEqual(write['SSEKMSKeyId'], self.key)
            self.assertEqual(write['ExpectedBucketOwner'], '123456789012')
        self.assertTrue(all('IfMatch' in write for write in self.s3.writes[1:]))

    def test_create_conflict_and_concurrent_write_conflict(self):
        with self.assertRaises(ConflictError):
            self.store.create(**self.identity)
        self.s3.race = True
        with self.assertRaises(ConflictError):
            self.advance('planned')
        self.assertEqual(self.store.read()[0]['stages'], {})

    def test_stale_writer_and_immutable_identity(self):
        stale = self.etag
        self.advance('planned')
        with self.assertRaises(ConflictError):
            self.store.transition(stale, **self.identity, stage='capacity', attempt=1, status='authorized')
        for field, value in [('chain_id', 'other'), ('deployment_generation', 'other'), ('revision', 'b' * 40)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.advance('authorized', **{field: value})
        self.assertEqual(self.store.read()[0]['sequence'], 1)

    def test_illegal_transitions_and_retries(self):
        with self.assertRaises(ValueError): self.advance('authorized')
        with self.assertRaises(ValueError): self.advance('planned', attempt=2)
        self.advance('planned')
        with self.assertRaises(ValueError): self.advance('planned')
        with self.assertRaises(ValueError): self.advance('applied')
        with self.assertRaises(ValueError): self.advance('planned', attempt=2)
        self.advance('expired')
        self.advance('planned', attempt=2)
        with self.assertRaises(ValueError): self.advance('authorized', attempt=1)
        self.advance('failed', attempt=2)
        self.advance('planned', attempt=3)

    def test_protection_and_prior_history_refused(self):
        with self.assertRaises(ValueError):
            ChainStateStore(self.s3, 'fixture-bucket', '123456789012', self.key, 'sandboxkit', 'chain-1')
        self.store.storage_protection_verifier = lambda: False
        for action in (self.store.read, lambda: self.store.create(**self.identity)):
            with self.assertRaises(ValueError): action()
        self.store.storage_protection_verifier = lambda: True
        self.s3.object = None
        self.s3.markers = [{'Key': self.store.key, 'VersionId': 'deleted', 'IsLatest': True}]
        with self.assertRaises(ConflictError): self.store.create(**self.identity)
        self.s3.markers = []
        self.s3.object = {'VersionId': 'older'}
        self.s3.versions = [self.s3.object]
        with self.assertRaises(ConflictError): self.store.create(**self.identity)

    def test_distinct_chains_keep_separate_history_and_reject_cross_chain_access(self):
        self.advance('planned')
        second = ChainStateStore(self.s3, 'fixture-bucket', '123456789012', self.key, 'sandboxkit',
                                 'chain-2', storage_protection_verifier=lambda: True)
        other_identity = {**self.identity, 'chain_id': 'chain-2', 'deployment_generation': 'generation-2'}
        with self.assertRaises(ValueError):
            second.create(**self.identity)
        etag, _ = second.create(**other_identity)
        etag, _ = second.transition(etag, **other_identity, stage='capacity', attempt=1, status='planned')
        self.assertEqual(second.read()[0]['chain_id'], 'chain-2')
        self.assertEqual(self.store.read()[0]['chain_id'], 'chain-1')
        with self.assertRaisesRegex(ValueError, 'Immutable chain identity differs'):
            second.transition(etag, **self.identity, stage='capacity', attempt=1, status='authorized')
        # A valid state belonging to another chain cannot be accepted under this key.
        self.s3.key = self.store.key
        first_body = self.s3.object['Body']
        self.s3.key = second.key
        self.s3.object['Body'] = first_body
        with self.assertRaises(ValueError):
            second.read()

    def test_older_state_restored_as_new_version_is_rejected(self):
        initial = self.s3.object['Body']
        self.advance('planned')
        self.advance('authorized')
        self.s3.put_object(Bucket='fixture-bucket', Key=self.store.key, Body=initial,
                           IfMatch=self.etag, ServerSideEncryption='aws:kms', SSEKMSKeyId=self.key)
        with self.assertRaises(ValueError):
            self.store.read()
        with self.assertRaises(ValueError):
            self.store.transition(self.s3.object['ETag'], **self.identity, stage='capacity', attempt=1, status='planned')

    def test_changed_identity_and_missing_history_are_rejected(self):
        self.advance('planned')
        import json
        other = json.loads(self.s3.object['Body'])
        other['chain_id'] = 'other'
        self.s3.put_object(Bucket='fixture-bucket', Key=self.store.key, Body=json.dumps(other).encode(),
                           IfMatch=self.etag, ServerSideEncryption='aws:kms', SSEKMSKeyId=self.key)
        with self.assertRaises(ValueError): self.store.read()
        self.s3.versions = [self.s3.object]
        with self.assertRaises(ValueError): self.store.read()

    def test_storage_requirements_and_corrupt_state_fail_closed(self):
        self.s3.versioning = 'Suspended'
        with self.assertRaises(ValueError): self.store.read()
        self.s3.versioning = 'Enabled'
        for field, value in [('VersionId', 'null'), ('ServerSideEncryption', 'AES256'), ('SSEKMSKeyId', 'wrong'), ('Body', b'{"schema":1,"schema":1}')]:
            old = self.s3.object[field]
            self.s3.object[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError): self.store.read()
            self.s3.object[field] = old


if __name__ == '__main__':
    unittest.main()


class VerifiedVersionReuse(StoreTest):
    """Found live (chain-45256486141): one `read` fetches every historic version, a bind reads the state about eight times, and the history had grown past 50 versions, so the
    bind outlasted its 15 minute job. A version ID names immutable content, so a version that passed its checks is reused; the whole history is still walked every time."""
    def gets(self):
        counter = {'n': 0}
        original = self.s3.get_object
        def counting(**kwargs):
            counter['n'] += 1
            return original(**kwargs)
        self.s3.get_object = counting
        return counter

    def grow(self, cycles=3):
        for number in range(1, cycles + 1):
            for status in ('planned', 'authorized', 'applying', 'failed'):
                self.advance(status, attempt=number)

    def test_a_second_read_fetches_only_the_head_and_returns_the_same_state(self):
        self.grow()
        counter = self.gets()
        first = self.store.read()
        after_first = counter['n']
        second = self.store.read()
        self.assertEqual(first, second)
        self.assertEqual(counter['n'] - after_first, 1)                              # only the head, which has no version ID to cache by
        self.assertLessEqual(after_first, 1 + 1 + 13)                                # head + up to the full history once

    def test_a_new_transition_fetches_only_the_new_version(self):
        self.grow()
        self.store.read()
        counter = self.gets()
        self.advance('planned', attempt=4)                                           # transition reads the state, writes one version
        self.assertLessEqual(counter['n'], 3)
        self.assertEqual(self.store.read()[0]['stages']['capacity'][-1], ['planned'])

    def test_a_callers_edits_to_the_returned_state_do_not_change_later_reads(self):
        self.grow(1)
        state = self.store.read()[0]
        state['stages']['capacity'].clear()
        state['sequence'] = 999
        again = self.store.read()[0]
        self.assertEqual(again['sequence'], 4)
        self.assertEqual(len(again['stages']['capacity']), 1)

    def test_a_rewritten_history_is_still_refused_after_versions_were_cached(self):
        import json
        self.grow(1)
        self.store.read()
        forged = json.loads(self.s3.object['Body'])
        forged['stages']['capacity'] = [['planned']]
        forged['sequence'] = 1
        self.s3.put_object(Bucket='fixture-bucket', Key=self.store.key, Body=json.dumps(forged).encode(), IfMatch=self.s3.object['ETag'],
                           ServerSideEncryption='aws:kms', SSEKMSKeyId=self.key)
        with self.assertRaises(ValueError):
            self.store.read()

    def test_concurrent_prefetch_gives_the_same_answer_and_only_runs_when_the_client_allows_it(self):
        self.grow()
        sequential = ChainStateStore(self.s3, 'fixture-bucket', '123456789012', self.key, 'sandboxkit', 'chain-1', storage_protection_verifier=lambda: True).read()
        self.s3.concurrent_reads = True
        parallel_store = ChainStateStore(self.s3, 'fixture-bucket', '123456789012', self.key, 'sandboxkit', 'chain-1', storage_protection_verifier=lambda: True)
        self.assertEqual(parallel_store.read(), sequential)
        self.assertEqual(len(parallel_store._verified_versions), 13)
        import chain_store_aws_cli
        self.assertTrue(chain_store_aws_cli.ChainStoreAwsCli.concurrent_reads)

    def test_a_failed_prefetch_falls_back_to_the_ordered_walk_and_fails_the_same_way(self):
        self.grow(1)
        self.s3.concurrent_reads = True
        fresh = ChainStateStore(self.s3, 'fixture-bucket', '123456789012', self.key, 'sandboxkit', 'chain-1', storage_protection_verifier=lambda: True)
        broken = self.s3.versions[2]
        original = broken['SSEKMSKeyId']
        broken['SSEKMSKeyId'] = 'wrong'
        try:
            with self.assertRaises(ValueError):
                fresh.read()
        finally:
            broken['SSEKMSKeyId'] = original
        self.assertNotIn(broken['VersionId'], fresh._verified_versions)               # a version that failed a check is never cached
        self.assertEqual(fresh.read()[0]['sequence'], 4)

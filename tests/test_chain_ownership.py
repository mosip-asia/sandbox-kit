import io
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from chain_ownership import ChainOwnership, OwnershipConflict


class S3Error(Exception):
    def __init__(self, code):
        self.response = {'Error': {'Code': code}}


class FakeS3:
    def __init__(self):
        self.object = None
        self.writes, self.gets = [], []
        self.versioning = 'Enabled'
        self.overrides = {}
        self.race = False
        self.receipt = None
        self.count = 0
        self.older = []

    def list_object_versions(self, **kwargs):
        rows = [] if self.object is None else [{'Key': kwargs['Prefix'], 'VersionId': self.object['VersionId'], 'IsLatest': True}]
        rows += [{'Key': kwargs['Prefix'], 'VersionId': version, 'IsLatest': False} for version in reversed(self.older)]
        return {'Versions': rows, 'DeleteMarkers': getattr(self, 'markers', []), 'IsTruncated': False}

    def get_bucket_versioning(self, **kwargs):
        return {'Status': self.versioning}

    def put_object(self, **kwargs):
        self.writes.append(kwargs)
        if self.race:
            raise S3Error('ConditionalRequestConflict')
        if 'IfMatch' in kwargs:
            if self.object is None or self.object['ETag'] != kwargs['IfMatch']:
                raise S3Error('PreconditionFailed')
        elif self.object is not None:
            raise S3Error('PreconditionFailed')
        self.count += 1
        if self.object is not None:
            self.older.append(self.object['VersionId'])
        self.object = {'Body': kwargs['Body'], 'VersionId': 'v%d' % self.count, 'ETag': '"e%d"' % self.count,
                       'ServerSideEncryption': kwargs['ServerSideEncryption'], 'SSEKMSKeyId': kwargs['SSEKMSKeyId']}
        return {'VersionId': self.receipt or 'v%d' % self.count}

    def get_object(self, **kwargs):
        self.gets.append(kwargs)
        if self.object is None:
            raise S3Error('NoSuchKey')
        result = {**self.object, **self.overrides}
        result['Body'] = io.BytesIO(result['Body'])
        return result


class OwnershipTest(unittest.TestCase):
    def setUp(self):
        self.s3 = FakeS3()
        self.kms = 'arn:aws:kms:ap-south-1:123456789012:key/fixture'
        self.guard = ChainOwnership(self.s3, 'fixture-bucket', '123456789012', self.kms, 'sandboxkit', storage_protection_verifier=lambda: True)
        self.identity = {'chain_id': 'chain-1', 'deployment_generation': 'generation-1',
                         'revision': 'a' * 40, 'authorization_id': 'auth-1'}

    def test_acquire_and_resume_check(self):
        record, version = self.guard.acquire(**self.identity)
        self.assertEqual(version, 'v1')
        self.assertEqual(record['environment'], 'sandboxkit')
        self.assertEqual(self.guard.require_owner(**self.identity), 'v1')
        put = self.s3.writes[0]
        self.assertEqual(put['Key'], 'environments/sandboxkit/chain-ownership.json')
        self.assertEqual((put['IfNoneMatch'], put['ExpectedBucketOwner']), ('*', '123456789012'))
        self.assertEqual((put['ServerSideEncryption'], put['SSEKMSKeyId']), ('aws:kms', self.kms))
        self.assertEqual(self.s3.gets[0]['VersionId'], 'v1')
        self.assertFalse(hasattr(self.guard, 'delete'))

    def test_release_then_a_new_chain_acquires_without_deleting_anything(self):
        self.guard.acquire(**self.identity)
        with self.assertRaises(OwnershipConflict):
            self.guard.release(**{**self.identity, 'chain_id': 'other'})
        released, version = self.guard.release(**self.identity)
        self.assertEqual(released['status'], 'released')
        self.assertEqual(version, 'v2')
        self.assertEqual(self.s3.writes[1]['IfMatch'], '"e1"')
        self.assertNotIn('IfNoneMatch', self.s3.writes[1])
        with self.assertRaises(OwnershipConflict):
            self.guard.require_owner(**self.identity)
        newer = {**self.identity, 'chain_id': 'chain-2', 'deployment_generation': 'generation-2',
                 'authorization_id': 'auth-2'}
        record, version = self.guard.acquire(**newer)
        self.assertEqual((record['chain_id'], version), ('chain-2', 'v3'))
        self.assertEqual(self.s3.writes[2]['IfMatch'], '"e2"')
        self.assertEqual(self.guard.require_owner(**newer), 'v3')
        self.assertFalse(hasattr(self.guard, 'delete'))

    def test_a_held_chain_still_cannot_be_taken_over_or_released_by_another(self):
        self.guard.acquire(**self.identity)
        other = {**self.identity, 'chain_id': 'chain-2', 'authorization_id': 'auth-2'}
        with self.assertRaises(OwnershipConflict):
            self.guard.acquire(**other)
        with self.assertRaises(OwnershipConflict):
            self.guard.release(**other)
        self.assertEqual(self.guard.read()[0]['chain_id'], 'chain-1')

    def test_a_stale_etag_loses_the_release_race(self):
        self.guard.acquire(**self.identity)
        original = self.s3.put_object
        def raced(**kwargs):
            self.s3.object = dict(self.s3.object, ETag='"changed"')
            return original(**kwargs)
        self.s3.put_object = raced
        with self.assertRaises(OwnershipConflict):
            self.guard.release(**self.identity)

    def test_released_twice_or_ambiguous_history_is_refused(self):
        self.guard.acquire(**self.identity)
        self.guard.release(**self.identity)
        with self.assertRaises(OwnershipConflict):
            self.guard.release(**self.identity)
        self.s3.markers = [{'Key': self.guard.key, 'VersionId': 'm1', 'IsLatest': False}]
        with self.assertRaises(OwnershipConflict):
            self.guard.acquire(**{**self.identity, 'chain_id': 'chain-2'})

    def test_no_reacquisition_or_takeover_and_racing_writer_conflicts(self):
        self.guard.acquire(**self.identity)
        for change in ({}, {'chain_id': 'other'}, {'deployment_generation': 'other'},
                       {'revision': 'b' * 40}, {'authorization_id': 'other'}):
            with self.subTest(change=change), self.assertRaises(OwnershipConflict):
                self.guard.acquire(**{**self.identity, **change})
            if change:
                with self.assertRaises(OwnershipConflict): self.guard.require_owner(**{**self.identity, **change})
        self.assertEqual(self.guard.read()[0]['chain_id'], 'chain-1')
        other = FakeS3()
        other.race = True
        guard = ChainOwnership(other, 'fixture-bucket', '123456789012', self.kms, 'sandboxkit', storage_protection_verifier=lambda: True)
        with self.assertRaises(OwnershipConflict): guard.acquire(**self.identity)

    def test_unversioned_unencrypted_or_corrupt_objects_are_refused(self):
        self.guard.acquire(**self.identity)
        for field, value in [('VersionId', 'null'), ('SSEKMSKeyId', 'wrong'),
                             ('ServerSideEncryption', 'AES256'), ('Body', b'{"schema":1,"schema":1}')]:
            self.s3.overrides = {field: value}
            with self.subTest(field=field), self.assertRaises(ValueError): self.guard.read()
        self.s3.overrides = {}
        self.s3.versioning = 'Suspended'
        with self.assertRaises(ValueError): self.guard.read()
        with self.assertRaises(ValueError): self.guard.acquire(**self.identity)

    def test_protection_and_prior_history_refused(self):
        with self.assertRaises(ValueError):
            ChainOwnership(self.s3, 'fixture-bucket', '123456789012', self.kms, 'sandboxkit')
        self.guard.storage_protection_verifier = lambda: False
        with self.assertRaises(ValueError): self.guard.acquire(**self.identity)
        with self.assertRaises(ValueError): self.guard.read()
        self.guard.storage_protection_verifier = lambda: True
        self.s3.markers = [{'Key': self.guard.key, 'VersionId': 'deleted', 'IsLatest': True}]
        with self.assertRaises(OwnershipConflict): self.guard.acquire(**self.identity)
        self.s3.markers = []
        self.s3.object = {'VersionId': 'older'}
        with self.assertRaises(OwnershipConflict): self.guard.acquire(**self.identity)

    def test_missing_receipt_and_wrong_scope_fail_closed(self):
        self.s3.receipt = 'null'
        with self.assertRaises(ValueError): self.guard.acquire(**self.identity)
        with self.assertRaises(OwnershipConflict): self.guard.acquire(**self.identity)
        with self.assertRaises(ValueError):
            ChainOwnership(self.s3, 'fixture-bucket', '999999999999', self.kms, 'sandboxkit', storage_protection_verifier=lambda: True)
        with self.assertRaises(ValueError):
            ChainOwnership(self.s3, 'fixture-bucket', '123456789012', self.kms, '../sandboxkit', storage_protection_verifier=lambda: True)


if __name__ == '__main__':
    unittest.main()

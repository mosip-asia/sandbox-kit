"""Initial chain authorizations are stored once in the protected versioned store."""
import copy
import datetime as dt
import hashlib
import io
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from chain_authorization_store import AuthorizationConflict, ChainAuthorizationStore


NOW = dt.datetime(2026, 11, 16, 12, tzinfo=dt.timezone.utc)
ACCOUNT = '123456789012'
KMS = 'arn:aws:kms:ap-south-1:' + ACCOUNT + ':key/test-key'


def fixture():
    authorization = {
        'id': 'chain-01', 'actor': 'operator', 'repository': 'org/repo',
        'ref': 'refs/heads/main', 'commit': 'a' * 40, 'config_sha256': 'b' * 64,
        'lock_sha256': {'upstream': 'c' * 64},
        'environments': {'sandboxkit': {'profile': 'hackathon', 'capabilities': []}},
        'stages': {'capacity': ['plan', 'deploy'], 'verify': ['verify'],
                   'teardown': ['teardown', 'delete-data']},
        'recovery_limit': 4, 'completion_mode': 'rehearsal',
        'issued_at': '2026-11-16T11:00:00Z', 'expires_at': '2026-11-16T13:00:00Z',
    }
    context = {'actor': 'operator', 'repository': 'org/repo', 'ref': 'refs/heads/main', 'permitted': True}
    return authorization, context


class Conflict(Exception):
    def __init__(self):
        self.response = {'Error': {'Code': 'PreconditionFailed'}}


class FakeS3:
    def __init__(self):
        self.versioning = 'Enabled'
        self.versions = {}
        self.markers = {}
        self.writes = []
        self.race = False

    def get_bucket_versioning(self, **kwargs):
        return {'Status': self.versioning}

    def list_object_versions(self, **kwargs):
        key = kwargs['Prefix']
        versions = self.versions.get(key, [])
        rows = [{'Key': key, 'VersionId': row['VersionId'], 'IsLatest': index == len(versions) - 1}
                for index, row in enumerate(versions)]
        return {'Versions': rows, 'DeleteMarkers': self.markers.get(key, []), 'IsTruncated': False}

    def put_object(self, **kwargs):
        self.writes.append(kwargs)
        key = kwargs['Key']
        if self.race or (kwargs.get('IfNoneMatch') == '*' and self.versions.get(key)):
            self.race = False
            raise Conflict()
        version = 'version-' + str(len(self.writes))
        row = {**kwargs, 'VersionId': version, 'ETag': '"' + hashlib.sha256(kwargs['Body']).hexdigest() + '"'}
        self.versions.setdefault(key, []).append(row)
        return {'VersionId': version, 'ETag': row['ETag']}

    def get_object(self, **kwargs):
        key = kwargs['Key']
        versions = self.versions.get(key, [])
        row = next((r for r in versions if r['VersionId'] == kwargs.get('VersionId')), None) if 'VersionId' in kwargs else (versions[-1] if versions else None)
        if row is None:
            raise ValueError('NoSuchKey')
        return {'Body': io.BytesIO(row['Body']), 'VersionId': row['VersionId'], 'ETag': row['ETag'],
                'ServerSideEncryption': row['ServerSideEncryption'], 'SSEKMSKeyId': row['SSEKMSKeyId']}


class ChainAuthorizationStoreTests(unittest.TestCase):
    def setUp(self):
        self.s3 = FakeS3()
        self.verification = True
        self.store = ChainAuthorizationStore(self.s3, 'fixture-bucket', ACCOUNT, KMS, 'sandboxkit',
                                             storage_protection_verifier=lambda: self.verification)
        self.authorization, self.context = fixture()

    def test_create_and_read_one_encrypted_conditional_version(self):
        receipt = self.store.create(self.authorization, self.context, NOW)
        key = 'environments/sandboxkit/authorizations/chain-01.json'
        self.assertEqual(receipt['key'], key)
        self.assertEqual(self.s3.writes[0]['IfNoneMatch'], '*')
        self.assertEqual(self.s3.writes[0]['ExpectedBucketOwner'], ACCOUNT)
        self.assertEqual(self.s3.writes[0]['ServerSideEncryption'], 'aws:kms')
        self.assertEqual(self.s3.writes[0]['SSEKMSKeyId'], KMS)
        value, version, digest = self.store.read('chain-01')
        self.assertEqual(value, self.authorization)
        self.assertEqual(version, receipt['version_id'])
        self.assertEqual(digest, receipt['sha256'])
        with self.assertRaises(AuthorizationConflict):
            self.store.create(self.authorization, self.context, NOW)

    def test_bad_permission_scope_expiry_and_environment_are_refused_before_write(self):
        context = dict(self.context, permitted=False)
        with self.assertRaises(ValueError):
            self.store.create(self.authorization, context, NOW)
        with self.assertRaises(ValueError):
            self.store.create(self.authorization, self.context, dt.datetime(2026, 11, 16, 13, tzinfo=dt.timezone.utc))
        other = copy.deepcopy(self.authorization)
        other['environments']['other'] = other['environments'].pop('sandboxkit')
        with self.assertRaises(ValueError):
            self.store.create(other, self.context, NOW)
        self.assertEqual(self.s3.writes, [])

    def test_protection_versioning_and_prior_history_are_required(self):
        self.verification = False
        with self.assertRaises(ValueError):
            self.store.create(self.authorization, self.context, NOW)
        self.verification = True
        self.s3.versioning = 'Suspended'
        with self.assertRaisesRegex(ValueError, 'versioning'):
            self.store.create(self.authorization, self.context, NOW)
        self.s3.versioning = 'Enabled'
        key = 'environments/sandboxkit/authorizations/chain-01.json'
        self.s3.markers[key] = [{'Key': key, 'VersionId': 'deleted', 'IsLatest': True}]
        with self.assertRaises(AuthorizationConflict):
            self.store.create(self.authorization, self.context, NOW)

    def test_racing_write_fails_and_ambiguous_read_is_refused(self):
        self.s3.race = True
        with self.assertRaises(AuthorizationConflict):
            self.store.create(self.authorization, self.context, NOW)
        self.assertEqual(self.s3.versions, {})
        self.store.create(self.authorization, self.context, NOW)
        key = 'environments/sandboxkit/authorizations/chain-01.json'
        self.s3.markers[key] = [{'Key': key, 'VersionId': 'deleted', 'IsLatest': True}]
        with self.assertRaisesRegex(ValueError, 'absent or ambiguous'):
            self.store.read('chain-01')


if __name__ == '__main__':
    unittest.main()

import io
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from chain_secret_store import ChainSecretStore


class S3Error(Exception):
    def __init__(self, code):
        self.response = {'Error': {'Code': code}}


class FakeS3:
    def __init__(self):
        self.objects, self.puts, self.gets = {}, [], []
        self.versioning = 'Enabled'
        self.overrides = {}
        self.conflict = None
        self.receipt_version = None

    def list_object_versions(self, **kwargs):
        rows = [{'Key': key, 'VersionId': value['VersionId'], 'IsLatest': True}
                for key, value in self.objects.items() if key.startswith(kwargs['Prefix'])]
        return {'Versions': rows, 'DeleteMarkers': getattr(self, 'markers', []), 'IsTruncated': False}

    def get_bucket_versioning(self, **kwargs):
        return {'Status': self.versioning}

    def put_object(self, **kwargs):
        self.puts.append(kwargs)
        key = kwargs['Key']
        if self.conflict:
            self.objects[key] = {'Body': self.conflict, 'VersionId': 'winner',
                                 'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': kwargs['SSEKMSKeyId']}
            self.conflict = None
            raise S3Error('ConditionalRequestConflict')
        if key in self.objects:
            raise S3Error('PreconditionFailed')
        self.objects[key] = {'Body': kwargs['Body'], 'VersionId': 'v1',
                             'ServerSideEncryption': kwargs['ServerSideEncryption'], 'SSEKMSKeyId': kwargs['SSEKMSKeyId']}
        return {'VersionId': self.receipt_version if self.receipt_version is not None else 'v1'}

    def get_object(self, **kwargs):
        self.gets.append(kwargs)
        if kwargs['Key'] not in self.objects:
            raise S3Error('NoSuchKey')
        result = {**self.objects[kwargs['Key']], **self.overrides}
        result['Body'] = io.BytesIO(result['Body'])
        return result


class SecretStoreTest(unittest.TestCase):
    def setUp(self):
        self.s3 = FakeS3()
        self.kms = 'arn:aws:kms:ap-south-1:123456789012:key/fixture'
        self.store = ChainSecretStore(self.s3, 'fixture-bucket', '123456789012', self.kms, 'sandboxkit', 'gen-1', storage_protection_verifier=lambda: True)

    def test_conditional_create_read_and_generation_scope(self):
        value, version = self.store.create_or_read('ssh-keypair', b'first-value')
        self.assertEqual((value, version), (b'first-value', 'v1'))
        put = self.s3.puts[0]
        self.assertEqual(put['Key'], 'environments/sandboxkit/generations/gen-1/generated-secrets/ssh-keypair')
        self.assertEqual((put['IfNoneMatch'], put['ExpectedBucketOwner']), ('*', '123456789012'))
        self.assertEqual((put['ServerSideEncryption'], put['SSEKMSKeyId']), ('aws:kms', self.kms))
        self.assertEqual(self.s3.gets[0]['VersionId'], 'v1')
        self.assertEqual(self.store.read('ssh-keypair'), (b'first-value', 'v1'))
        other = ChainSecretStore(self.s3, 'fixture-bucket', '123456789012', self.kms, 'sandboxkit', 'gen-2', storage_protection_verifier=lambda: True)
        self.assertEqual(other.create_or_read('ssh-keypair', b'second-value')[0], b'second-value')

    def test_existing_and_concurrent_winner_are_recovered(self):
        self.store.create_or_read('pin', b'original')
        self.assertEqual(self.store.create_or_read('pin', b'discarded'), (b'original', 'v1'))
        self.s3.conflict = b'race-winner'
        self.assertEqual(self.store.create_or_read('password', b'race-loser'), (b'race-winner', 'winner'))
        self.assertNotIn('VersionId', self.s3.gets[-1])

    def test_encryption_version_and_corruption_rejected(self):
        self.store.create_or_read('pin', b'value')
        for field, value in [('ServerSideEncryption', 'AES256'), ('SSEKMSKeyId', 'wrong'), ('VersionId', 'null'), ('Body', b'')]:
            self.s3.overrides = {field: value}
            with self.subTest(field=field), self.assertRaises(ValueError): self.store.read('pin')
        self.s3.overrides = {'VersionId': 'wrong'}
        with self.assertRaises(ValueError): self.store.create_or_read('another', b'value')
        self.s3.overrides = {'Body': b'altered'}
        with self.assertRaises(ValueError): self.store.create_or_read('third', b'value')
        self.s3.overrides = {}
        self.s3.receipt_version = 'null'
        with self.assertRaises(ValueError): self.store.create_or_read('fourth', b'value')

    def test_protection_and_ambiguous_history_refused(self):
        with self.assertRaises(ValueError):
            ChainSecretStore(self.s3, 'fixture-bucket', '123456789012', self.kms, 'sandboxkit', 'gen-1')
        self.store.storage_protection_verifier = lambda: False
        with self.assertRaises(ValueError): self.store.create_or_read('pin', b'value')
        with self.assertRaises(ValueError): self.store.read('pin')
        self.store.storage_protection_verifier = lambda: True
        key = self.store.prefix + 'pin'
        self.s3.markers = [{'Key': key, 'VersionId': 'deleted', 'IsLatest': True}]
        with self.assertRaises(ValueError): self.store.create_or_read('pin', b'value')
        self.assertFalse(self.s3.puts)
        self.s3.markers = []
        self.store.create_or_read('pin', b'value')
        self.s3.markers = [{'Key': key, 'VersionId': 'deleted', 'IsLatest': False}]
        with self.assertRaises(ValueError): self.store.read('pin')
        with self.assertRaises(ValueError): self.store.create_or_read('pin', b'value')

    def test_invalid_scope_inputs_and_disabled_versioning_fail_closed(self):
        for name in ('../pin', '', 'path/name'):
            with self.subTest(name=name), self.assertRaises(ValueError): self.store.create_or_read(name, b'value')
        for value in (b'', 'string', b'x' * (64 * 1024 * 1024 + 1)):
            with self.assertRaises(ValueError): self.store.create_or_read('pin', value)
        self.s3.versioning = 'Suspended'
        with self.assertRaises(ValueError): self.store.create_or_read('pin', b'value')
        self.assertEqual(self.s3.puts, [])
        with self.assertRaises(ValueError): ChainSecretStore(self.s3, 'fixture-bucket', '999999999999', self.kms, 'sandboxkit', 'gen-1', storage_protection_verifier=lambda: True)


if __name__ == '__main__':
    unittest.main()

"""Exercise actual AWS CLI argument construction without contacting AWS."""
import base64
import datetime
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from reference_checkpoint_store import CheckpointStore


class FakeCommands:
    environment = 'sandboxkit'
    expiry = datetime.datetime(2026, 10, 20, 6, tzinfo=datetime.timezone.utc)
    def now(self): return datetime.datetime(2026, 10, 20, tzinfo=datetime.timezone.utc)
    def __init__(self, review, raw):
        self.review, self.raw, self.calls, self.bad = review, raw, [], {}
    def invoke(self, phase, argv, timeout):
        self.calls.append(argv)
        sha = hashlib.sha256(self.raw).hexdigest()
        checksum = base64.b64encode(bytes.fromhex(sha)).decode()
        if 'get-caller-identity' in argv:
            return json.dumps({'Account': self.bad.get('Account', self.review['account_id'])}).encode()
        if 'put-object' in argv:
            return json.dumps({'VersionId': 'version-one', 'ChecksumSHA256': checksum}).encode()
        if 'get-object' in argv:
            Path(argv[-1]).write_bytes(self.bad.get('body', self.raw))
            return b'{}'
        return json.dumps({'VersionId': 'version-one', 'ChecksumSHA256': checksum,
            'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': self.review['kms_key_arn'],
            'Metadata': {'sha256': sha}, 'ObjectLockMode': 'COMPLIANCE',
            'ObjectLockRetainUntilDate': self.review['retain_until'], 'ContentLength': len(self.raw),
            **{k: v for k, v in self.bad.items() if k != 'body'}}).encode()


class Store(unittest.TestCase):
    def setUp(self):
        self.raw = b'protected-checkpoint-fixture'
        self.sha = hashlib.sha256(self.raw).hexdigest()
        self.review = {'profile': 'fixture-profile', 'region': 'ap-south-1', 'account_id': '123456789012',
            'bucket': 'reviewed-fixture-bucket', 'kms_key_arn': 'arn:aws:kms:ap-south-1:123456789012:key/fixture-key',
            'environment': 'sandboxkit', 'operation_id': 'fixture', 'retain_until': '2026-10-21T00:00:00Z',
            'prefix': 'environments/sandboxkit/checkpoints/fixture/'}
        self.commands = FakeCommands(self.review, self.raw)
        self.store = CheckpointStore(self.commands, self.review)

    def publish(self, root):
        path = root / 'bundle.json'; path.write_bytes(self.raw); path.chmod(0o600)
        return self.store.publish(path, self.sha)

    def test_publish_and_restore_use_exact_immutable_encrypted_version(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            publication = self.publish(root)
            reference = json.loads(publication['reference'])
            repeated = self.store.publish(root / 'bundle.json', self.sha)
            self.assertEqual(repeated, publication)
            self.assertEqual(sum('put-object' in c for c in self.commands.calls), 1)
            result = self.store.download(reference, root / 'restored.json')
            self.assertEqual(result['sha256'], self.sha)
            self.assertFalse(result['runtime_accepted'])
            put = next(c for c in self.commands.calls if 'put-object' in c)
            self.assertEqual(put[put.index('--if-none-match') + 1], '*')
            self.assertEqual(put[put.index('--object-lock-mode') + 1], 'COMPLIANCE')
            get = next(c for c in self.commands.calls if 'get-object' in c)
            self.assertEqual(get[get.index('--version-id') + 1], 'version-one')
            with self.assertRaises(ValueError): self.store.download(reference, root / 'restored.json')

    def test_wrong_account_prevents_upload(self):
        self.commands.bad['Account'] = '999999999999'
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
            self.publish(Path(directory).resolve())
        self.assertFalse(any('put-object' in c for c in self.commands.calls))

    def test_wrong_storage_receipts_and_corrupt_download_fail(self):
        for field, value in [('ServerSideEncryption', 'AES256'), ('ObjectLockMode', 'GOVERNANCE'),
                             ('VersionId', 'null'), ('SSEKMSKeyId', 'other-key'),
                             ('ObjectLockRetainUntilDate', '2026-10-20T05:00:00Z'), ('ChecksumSHA256', 'wrong')]:
            self.commands.bad = {field: value}
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
                self.publish(Path(directory).resolve())
        self.commands.bad = {}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); reference = json.loads(self.publish(root)['reference'])
            self.commands.bad = {'body': b'corrupt'}
            with self.assertRaises(ValueError): self.store.download(reference, root / 'download')

    def test_wrong_scope_and_retention_rejected_without_commands(self):
        for field, value in [('prefix', 'shared/checkpoints/'), ('environment', 'other'),
                             ('retain_until', '2026-10-20T01:00:00Z'),
                             ('kms_key_arn', 'arn:aws:kms:ap-south-1:999999999999:key/key')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                CheckpointStore(self.commands, {**self.review, field: value})
        self.assertEqual(self.commands.calls, [])


if __name__ == '__main__': unittest.main()

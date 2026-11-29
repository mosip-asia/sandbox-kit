"""Tests for restoring a sealed review bundle for planning."""
import hashlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_restore
import chain_stage_output
import hosts_review_runner


class Client:
    def __init__(self):
        self.objects = {}

    def put_object(self, **kw):
        self.objects[kw['Key']] = kw['Body']

    def get_object(self, **kw):
        return {'Body': io.BytesIO(self.objects[kw['Key']])}

    def head_object(self, **kw):
        body = self.objects[kw['Key']]
        return {'ContentLength': len(body), 'ServerSideEncryption': 'aws:kms',
                'SSEKMSKeyId': 'arn:aws:kms:ap-south-1:123456789012:key/k',
                'ETag': '"fixture"', 'VersionId': 'v1'}


class Store:
    bucket, account_id = 'b', '123456789012'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/k'

    def __init__(self):
        self.client = Client()


class RestoreTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        with tempfile.TemporaryDirectory() as directory:
            src = Path(directory, 'src')
            (src / 'tools').mkdir(parents=True)
            (src / 'main.tfvars.json').write_bytes(b'{}')
            (src / 'tools/kubectl').write_bytes(b'bin')
            self.sealed = hosts_review_runner.archive(src)
            Path(directory, 'bundle.tar').write_bytes(self.sealed)
            Path(directory, 'stage.json').write_bytes(b'{"x": 1}')
            chain_stage_output.retain('e1', 'chain-1', 'platform', 'plan', 1, directory, ['bundle.tar', 'stage.json'], store=self.store)

    def test_restores_the_files_after_checking_both_digests(self):
        root = Path(tempfile.mkdtemp()).resolve() / 'bundle'
        chain_restore.restore('e1', 'chain-1', 'platform', 1, hashlib.sha256(self.sealed).hexdigest(), root,
                              hashlib.sha256(b'{"x": 1}').hexdigest(), store=self.store)
        self.assertEqual((root / 'main.tfvars.json').read_bytes(), b'{}')
        self.assertEqual((root / 'tools/kubectl').read_bytes(), b'bin')

    def test_a_wrong_digest_restores_nothing(self):
        for bundle, review in (('0' * 64, None), (hashlib.sha256(self.sealed).hexdigest(), '0' * 64)):
            root = Path(tempfile.mkdtemp()).resolve() / 'bundle'
            with self.subTest(bundle=bundle[:4], review=review), self.assertRaises(ValueError):
                chain_restore.restore('e1', 'chain-1', 'platform', 1, bundle, root, review, store=self.store)
            self.assertFalse(root.exists())


if __name__ == '__main__':
    unittest.main()

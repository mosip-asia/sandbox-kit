"""Chart-only S3 retrieval uses mock reads and local archives."""
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from runner_chart_cache import archive_inventory, fetch_chart


def chart():
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w:gz') as archive:
        raw = b'apiVersion: v2\nname: example\nversion: 1.0.0\n'
        info = tarfile.TarInfo('example/Chart.yaml')
        info.size = len(raw)
        archive.addfile(info, io.BytesIO(raw))
    return output.getvalue()


class S3:
    def __init__(self, data):
        self.data = data
        self.calls = []
    def get_object(self, **kwargs):
        self.calls.append(kwargs)
        return {'Body': io.BytesIO(self.data), 'ContentLength': len(self.data)}


class ChartCacheTests(unittest.TestCase):
    def setUp(self):
        self.data = chart()
        self.sha = hashlib.sha256(self.data).hexdigest()
        self.row = {'sha256': self.sha, 'cache_filename': self.sha + '.tgz', 'bytes': len(self.data),
                    'status': 'package_verified', 'repository': 'https://example.com',
                    'index_digest_sha256': self.sha, 'inventory': archive_inventory(self.data)}
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.s3 = S3(self.data)

    def fetch(self, key='artifacts/chart', row=None, sha=None, destination=None):
        return fetch_chart(self.s3, 'private-bucket', key, '123456789012',
                           json.dumps({'charts': [self.row if row is None else row]}).encode(),
                           self.sha if sha is None else sha, destination or self.root)

    def test_verified_chart_installs_once(self):
        target = self.fetch()
        self.assertEqual(target.read_bytes(), self.data)
        self.assertEqual(target.name, self.sha + '.tgz')
        self.assertEqual(self.s3.calls[0]['ExpectedBucketOwner'], '123456789012')
        with self.assertRaises(ValueError):
            self.fetch()

    def test_tampering_and_inventory_mismatch_leave_no_file(self):
        self.s3.data = b'x' * len(self.data)
        with self.assertRaises(ValueError):
            self.fetch()
        self.assertEqual(list(self.root.iterdir()), [])
        self.s3.data = self.data
        bad = copy.deepcopy(self.row)
        bad['inventory']['metadata']['name'] = 'other'
        with self.assertRaises(ValueError):
            self.fetch(row=bad)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_path_traversal_and_bad_lock_rejected_before_read(self):
        for key in ('../chart', '/chart', 'a/../../chart', 'a//chart'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.fetch(key=key)
        bad = copy.deepcopy(self.row)
        bad['cache_filename'] = '../chart.tgz'
        with self.assertRaises(ValueError):
            self.fetch(row=bad)
        self.assertEqual(self.s3.calls, [])

    def test_symlink_destination_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            link = Path(directory) / 'link'
            link.symlink_to(self.root, target_is_directory=True)
            with self.assertRaises(ValueError):
                self.fetch(destination=link)
        self.assertEqual(self.s3.calls, [])


if __name__ == '__main__':
    unittest.main()

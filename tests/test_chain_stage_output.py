"""Tests for retaining a stage's output files in the chain's encrypted evidence."""
import io
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_stage_output as output


class Client:
    region = 'ap-south-1'

    def __init__(self):
        self.objects = {}
        self.hide_from_head = False

    def put_object(self, **kw):
        assert kw['IfNoneMatch'] == '*' and kw['ServerSideEncryption'] == 'aws:kms'
        if kw['Key'] in self.objects:
            raise RuntimeError('exists')
        self.objects[kw['Key']] = kw['Body']

    def get_object(self, **kw):
        return {'Body': io.BytesIO(self.objects[kw['Key']])}

    def head_object(self, **kw):
        body = self.objects[kw['Key']]
        if hasattr(self, 'modified_at'):
            return {'LastModified': self.modified_at}
        return {'ContentLength': 0 if self.hide_from_head else len(body), 'ServerSideEncryption': 'aws:kms',
                'SSEKMSKeyId': 'arn:aws:kms:ap-south-1:123456789012:key/k',
                'ETag': '"fixture"', 'VersionId': 'v1'}


class Store:
    bucket, account_id = 'b', '123456789012'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/k'

    def __init__(self):
        self.client = Client()


class OutputTests(unittest.TestCase):
    def retain(self, store, files=None, names=('foundation-inventory.json',), attempt=1):
        with tempfile.TemporaryDirectory() as directory:
            for name, data in (files if files is not None else {'foundation-inventory.json': b'{"hosts": 2}'}).items():
                Path(directory, name).write_bytes(data)
            return output.retain('hackathon-small', 'chain-1', 'capacity', 'deploy', attempt, directory, list(names), store=store)

    def test_retains_files_once_under_the_chain_key_and_reads_them_back_verified(self):
        store = Store()
        result = self.retain(store)
        prefix = 'environments/hackathon-small/chains/chain-1/capacity/deploy/1/'
        self.assertEqual(result['evidence_prefix'], prefix)
        self.assertEqual(result['metadata_head_verified'], 2)
        self.assertEqual(result['store_region'], 'ap-south-1')
        self.assertEqual(set(store.client.objects), {prefix + 'foundation-inventory.json', prefix + 'output-evidence.json'})
        self.assertEqual(output.read('hackathon-small', 'chain-1', 'capacity', 'deploy', 1, 'foundation-inventory.json',
                                     store=store), b'{"hosts": 2}')

    def test_the_modified_time_of_a_retained_output_is_utc_and_needs_a_zone(self):
        import datetime
        store = Store()
        store.client.objects['environments/hackathon-small/chains/chain-1/platform/deploy/1/platform-first-initialization.json'] = b'{}'
        args = ('hackathon-small', 'chain-1', 'platform', 'deploy', 1, 'platform-first-initialization.json')
        ist = datetime.timezone(datetime.timedelta(hours=7))
        store.client.modified_at = datetime.datetime(2026, 11, 21, 6, 0, tzinfo=ist)
        self.assertEqual(output.modified(*args, store=store),
                         datetime.datetime(2026, 11, 20, 23, 0, tzinfo=datetime.timezone.utc))
        store.client.modified_at = datetime.datetime(2026, 11, 21, 6, 0)
        with self.assertRaises(ValueError):
            output.modified(*args, store=store)
        with self.assertRaises(ValueError):
            output.modified(*args[:5], '../x', store=store)

    def test_a_tampered_object_is_refused_when_read(self):
        store = Store()
        self.retain(store)
        key = 'environments/hackathon-small/chains/chain-1/capacity/deploy/1/foundation-inventory.json'
        store.client.objects[key] = b'{"hosts": 99}'
        with self.assertRaises(ValueError):
            output.read('hackathon-small', 'chain-1', 'capacity', 'deploy', 1, 'foundation-inventory.json', store=store)

    def test_empty_missing_unsafe_or_repeated_outputs_are_refused_and_never_overwrite(self):
        for kwargs in ({'files': {'foundation-inventory.json': b''}}, {'files': {}},
                       {'names': ('../x',), 'files': {}}, {'names': ('a', 'a'), 'files': {'a': b'x'}}):
            with self.subTest(kwargs=list(kwargs)), self.assertRaises(output.OutputFailure):
                self.retain(Store(), **kwargs)
        store = Store()
        self.retain(store)
        with self.assertRaises(output.OutputFailure) as caught:
            self.retain(store)
        self.assertEqual(str(caught.exception), 'upload')

    def test_successful_put_must_be_visible_in_metadata_head(self):
        store = Store()
        store.client.hide_from_head = True
        with self.assertRaises(output.OutputFailure) as caught:
            self.retain(store)
        self.assertEqual(str(caught.exception), 'metadata_head')

    def test_nested_relative_names_are_kept_and_unsafe_ones_refused(self):
        store = Store()
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'hosts').mkdir()
            Path(directory, 'hosts/main.kubeconfig').write_bytes(b'kube')
            Path(directory, 'hosts/postgres.password').write_bytes(b'pw')
            output.retain('hackathon-small', 'chain-1', 'hosts', 'deploy', 1, directory,
                          ['hosts/main.kubeconfig', 'hosts/postgres.password'], store=store)
        prefix = 'environments/hackathon-small/chains/chain-1/hosts/deploy/1/'
        self.assertIn(prefix + 'hosts/main.kubeconfig', store.client.objects)
        self.assertEqual(output.read('hackathon-small', 'chain-1', 'hosts', 'deploy', 1, 'hosts/postgres.password',
                                     store=store), b'pw')
        for bad in ('../x', '/abs', 'a//b', 'a/./b', '.hidden', 'a/.hidden'):
            with self.subTest(bad=bad), self.assertRaises(output.OutputFailure):
                self.retain(Store(), names=(bad,), files={})

    def test_cli_reads_verified_output_to_private_file(self):
        store = Store()
        self.retain(store)
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory, 'nested', 'inventory.json')
            with mock.patch.object(output.dispatch, 'authorization_store', return_value=store), \
                 mock.patch.object(output.ke, 'load', return_value={}):
                with mock.patch('sys.stdout', new_callable=io.StringIO) as stdout:
                    output.main(['--environment', 'hackathon-small', '--chain-id', 'chain-1',
                                 '--stage', 'capacity', '--action', 'deploy', '--attempt', '1',
                                 '--file', 'foundation-inventory.json', '--read-output', str(destination)])
            self.assertEqual(destination.read_bytes(), b'{"hosts": 2}')
            self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
            result = json.loads(stdout.getvalue())
            self.assertTrue(result['read_back'])
            self.assertEqual(result['sha256'], hashlib.sha256(b'{"hosts": 2}').hexdigest())


if __name__ == '__main__':
    unittest.main()

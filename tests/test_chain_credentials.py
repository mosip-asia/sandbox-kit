"""Tests for runner-side generation of chain credentials."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache
import chain_credentials
import chain_ownership

SHA = 'a' * 40


class Store:
    client, bucket, account_id = object(), 'bucket', '123456789012'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/k'
    storage_protection_verifier = staticmethod(lambda: True)

    def read(self, authorization_id):
        return {'id': 'chain-1'}, 'v1', 'd'


class State:
    def __init__(self, *args, **kwargs):
        pass

    def read(self):
        return {'deployment_generation': 'gen-1', 'revision': SHA}, 'etag', 'ver'


class Owner:
    def __init__(self, fail=False):
        self.fail, self.calls = fail, []

    def require_owner(self, **kwargs):
        if self.fail:
            raise chain_ownership.OwnershipConflict('held')
        self.calls.append(kwargs)


class Secrets:
    def __init__(self, *args, **kwargs):
        self.args = args


def run(owner=None, generated=None, publisher=lambda *a: ['iam']):
    with patch('artifact_cache.materialize_charts', return_value=0), \
            patch('runner_saml.generate_and_retain', return_value=({}, 's3')), \
            patch('runner_credentials.generate_and_retain', generated or (lambda store, lock, cache: ({}, 'v9'))):
        return chain_credentials.run('e1', 'chain-1', config={}, store=Store(), state_factory=State,
                                     ownership=owner or Owner(), secret_factory=Secrets, lock_bytes=b'{"charts":[]}',
                                     publisher=publisher)


class ChainCredentialsTests(unittest.TestCase):
    def test_generates_for_the_owned_generation_and_prints_no_values(self):
        owner = Owner()
        result = run(owner)
        self.assertEqual(result, {'chain_id': 'chain-1', 'deployment_generation': 'gen-1',
                                  'object': 'runner-inputs', 'version': 'v9',
                                  'saml_signing_version': 's3', 'site_sign_ins': ['iam']})
        self.assertEqual(owner.calls[0]['deployment_generation'], 'gen-1')

    def test_a_failed_publication_of_the_copies_is_reported_and_stops_nothing(self):
        def broken(*arguments):
            raise RuntimeError('holds hunter2-secret')
        result = run(publisher=broken)
        self.assertEqual((result['version'], result['site_sign_ins']), ('v9', 'not_published:RuntimeError'))
        self.assertNotIn('hunter2', repr(result))

    def test_not_the_owner_generates_nothing(self):
        called = []
        with self.assertRaises(chain_credentials.CredentialFailure) as caught:
            run(Owner(fail=True), lambda *a: called.append(1))
        self.assertEqual(str(caught.exception), 'ownership')
        self.assertEqual(called, [])

    def test_generation_failure_names_only_the_phase(self):
        def boom(*args):
            raise ValueError('secret-ish detail')
        with self.assertRaises(chain_credentials.CredentialFailure) as caught:
            run(generated=boom)
        self.assertEqual(str(caught.exception), 'generate_and_retain')

    def test_progress_names_phases_without_printing_failure_details(self):
        output = io.StringIO()
        def broken(*args):
            raise ValueError('private-value-must-not-appear')
        with contextlib.redirect_stdout(output), self.assertRaises(chain_credentials.CredentialFailure):
            run(generated=broken)
        self.assertIn('Credential phase: charts', output.getvalue())
        self.assertIn('Credential phase: generate_and_retain', output.getvalue())
        self.assertNotIn('private-value-must-not-appear', output.getvalue())


class FakeClient:
    def __init__(self, objects):
        self.objects = objects

    def get_object(self, **kw):
        return {'Body': io.BytesIO(self.objects[kw['Key']])}


class MaterializeTests(unittest.TestCase):
    def lock(self, data):
        digest = hashlib.sha256(data).hexdigest()
        real = json.loads((KIT / 'upstream-lock.json').read_bytes())
        git = next(c for c in real['charts'] if not c.get('url'))
        return digest, {'charts': [{'chart': 'c', 'sha256': digest, 'cache_filename': digest + '.tgz', 'url': 'https://x/c'}, git]}, git

    def test_cached_blobs_and_repository_charts_are_both_written_and_checked(self):
        digest, lock, git = self.lock(b'chart')
        client = FakeClient({artifact_cache.object_key('e1', digest): b'chart'})
        with tempfile.TemporaryDirectory() as directory:
            written = artifact_cache.materialize_charts(client, 'b', '123456789012', 'e1', lock, directory)
            self.assertGreaterEqual(written, 2)   # the cached blob, the lock's repository chart, and the derived Istio chart
            self.assertTrue((Path(directory) / ('6392806a0c19acd7ffeb63e0721273461475e39fc94ddb5bea23796724d1af49.tgz')).exists())
            self.assertEqual((Path(directory) / (digest + '.tgz')).read_bytes(), b'chart')
            self.assertEqual(hashlib.sha256((Path(directory) / git['cache_filename']).read_bytes()).hexdigest(), git['sha256'])

    def test_a_tampered_cached_blob_is_refused_on_consumption(self):
        digest, lock, _ = self.lock(b'chart')
        client = FakeClient({artifact_cache.object_key('e1', digest): b'tampered'})
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
            artifact_cache.materialize_charts(client, 'b', '123456789012', 'e1', lock, directory)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_selective_download_only_fetches_required_locked_charts(self):
        def chart(name, data):
            digest = hashlib.sha256(data).hexdigest()
            return {'chart': name, 'sha256': digest, 'cache_filename': digest + '.tgz', 'url': 'https://x/' + name}
        wanted, ignored = chart('wanted', b'needed'), chart('other', b'other')
        client = FakeClient({artifact_cache.object_key('e1', wanted['sha256']): b'needed'})
        with tempfile.TemporaryDirectory() as directory:
            count = artifact_cache.materialize_charts(client, 'b', '123456789012', 'e1',
                                                       {'charts': [wanted, ignored]}, directory, chart_names={'wanted'})
            self.assertEqual(count, 1)
            self.assertEqual((Path(directory) / wanted['cache_filename']).read_bytes(), b'needed')
            self.assertEqual(len(list(Path(directory).iterdir())), 1)

    def test_selective_download_rejects_missing_or_ambiguous_chart(self):
        digest, lock, _ = self.lock(b'chart')
        client = FakeClient({artifact_cache.object_key('e1', digest): b'chart'})
        with tempfile.TemporaryDirectory() as directory:
            for bad_lock, names in ((lock, {'missing'}), ({'charts': [lock['charts'][0]] * 2}, {'c'})):
                with self.subTest(names=names), self.assertRaisesRegex(ValueError, 'missing or ambiguous'):
                    artifact_cache.materialize_charts(client, 'b', '123456789012', 'e1', bad_lock, directory, chart_names=names)


class StringCacheTests(unittest.TestCase):
    def test_a_plain_string_cache_directory_reaches_generation_and_validation_as_a_path(self):
        import runner_credentials
        seen = []

        class Store:
            def create_or_read(self, name, value):
                return value, 'v1'

        def fake_generate(lock, cache):
            seen.append(isinstance(cache, Path))
            return {'k': 'v'}

        def fake_validate(bundle, lock, cache):
            seen.append(isinstance(cache, Path))

        with patch.object(runner_credentials, 'generate', fake_generate), \
                patch.object(runner_credentials, '_validate_bundle', fake_validate):
            runner_credentials.generate_and_retain(Store(), {}, '/tmp/charts')
        self.assertEqual(seen, [True, True])


if __name__ == '__main__':
    unittest.main()

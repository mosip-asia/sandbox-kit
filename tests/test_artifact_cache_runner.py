"""The artifact-cache runner that the chain's prepare step executes, run in process against a fake store and a fake source."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache as ac
import artifact_cache_runner as cache_runner
from test_artifact_acquisition import Source, Store, entry, sha, A, B, C, KMS, ACCOUNT

ENV = 'sandboxkit'
LOCK = {'charts': [{'chart': 'a', 'version': '1', 'sha256': sha(A), 'bytes': len(A), 'url': 'https://x/a'}],
        'foundation_artifacts': [], 'foundation_test': {'artifact_hashes': {}}}
EXTRAS = [dict(entry('wheel-b', B), filename=sha(B) + '.whl'), dict(entry('chart-c', C), filename=sha(C) + '.tgz')]
SOURCE = {'https://x/a': A, EXTRAS[0]['url']: B, EXTRAS[1]['url']: C}


class Runner(unittest.TestCase):
    def go(self, store, source, *, reference, mode='populate', lock=LOCK):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / 'upstream-lock.json').write_text(json.dumps(lock))
            env = {'GITHUB_ACTIONS': 'true', 'GITHUB_REPOSITORY': 'o/r', 'GITHUB_REF': 'refs/heads/main'}
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, env), mock.patch.object(cache_runner, 'ROOT', Path(root)), \
                    mock.patch.object(cache_runner.runner, '_protected_store', return_value=({'account': ACCOUNT, 'region': 'ap-south-1'}, 'bucket', KMS)), \
                    mock.patch.object(cache_runner.chain_store_aws_cli, 'ChainStoreAwsCli', return_value=store), \
                    mock.patch.object(ac, 'os_input_bytes', return_value=(b'{}', b'')), mock.patch.object(ac, 'os_entries', return_value=[]), \
                    mock.patch.object(ac, 'fetch_https', source), mock.patch.object(ac, 'reference_extra_entries', return_value=EXTRAS), \
                    mock.patch.object(ac.time, 'sleep', lambda seconds: None), \
                    mock.patch('kit_environments.load', return_value={}), \
                    mock.patch('kit_environments.environment', return_value={'profile': 'rdi-reference' if reference else 'hackathon'}), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    cache_runner.main(['--environment', ENV, '--mode', mode])
                    code = 0
                except SystemExit as exit_:
                    code = exit_.code
        return code, out.getvalue(), err.getvalue()

    def test_a_fresh_fork_with_an_empty_cache_is_prepared_for_the_reference_profile(self):
        store = Store()
        code, out, err = self.go(store, Source(SOURCE), reference=True)
        self.assertEqual(code, 0, err)
        result = json.loads(out.strip().splitlines()[-1])
        self.assertEqual((result['fetched'], result['reference_fetched'], result['reference_verified']), (1, 2, 2))
        for item, data in ((LOCK['charts'][0], A), (EXTRAS[0], B), (EXTRAS[1], C)):
            self.assertEqual(store.versions[ac.object_key(ENV, item['sha256'])][-1][1], data)

    def test_the_chain_step_hashes_every_cached_object_and_repairs_same_size_corruption_before_capacity(self):
        store = Store()
        self.assertEqual(self.go(store, Source(SOURCE), reference=True)[0], 0)
        for data in (A, B, C):                                           # corrupt the sized chart and both reference blobs, same size
            store.replace_latest(ac.object_key(ENV, sha(data)), bytes(b ^ 0xFF for b in data))
        code, out, err = self.go(store, Source(SOURCE), reference=True)
        self.assertEqual(code, 0, err)
        result = json.loads(out.strip().splitlines()[-1])
        self.assertEqual((result['repaired'], result['reference_repaired'], result['objects_hashed']), (1, 2, 1))
        for data in (A, B, C):
            self.assertEqual(store.versions[ac.object_key(ENV, sha(data))][-1][1], data)
        again = Source({})
        self.assertEqual(self.go(store, again, reference=True)[0], 0)      # a second run needs no download
        self.assertEqual(again.calls, [])

    def test_a_denied_repair_fails_the_chain_step_and_leaves_the_corrupt_object(self):
        store = Store()
        self.assertEqual(self.go(store, Source(SOURCE), reference=False)[0], 0)
        bad = bytes(b ^ 0xFF for b in A)
        store.replace_latest(ac.object_key(ENV, sha(A)), bad)
        store.deny.add('put')
        code, out, err = self.go(store, Source(SOURCE), reference=False)
        self.assertEqual(code, 2)
        self.assertIn('denied a-1', err)
        self.assertEqual(store.versions[ac.object_key(ENV, sha(A))][-1][1], bad)

    def test_the_selection_profile_does_not_fetch_the_reference_blobs(self):
        store, source = Store(), Source(SOURCE)
        code, out, err = self.go(store, source, reference=False)
        self.assertEqual(code, 0, err)
        self.assertNotIn(EXTRAS[0]['url'], source.calls)

    def test_a_partial_cache_fetches_only_what_is_missing_and_a_complete_one_fetches_nothing(self):
        store = Store()
        store.seed(ac.object_key(ENV, sha(A)), A)
        store.seed(ac.object_key(ENV, sha(B)), B)
        source = Source(SOURCE)
        code, out, err = self.go(store, source, reference=True)
        self.assertEqual(code, 0, err)
        self.assertEqual(source.calls, [EXTRAS[1]['url']])
        again = Source({})
        self.assertEqual(self.go(store, again, reference=True)[0], 0)
        self.assertEqual(again.calls, [])

    def test_an_unavailable_source_fails_closed_naming_the_artifact_and_nothing_else(self):
        store = Store()
        code, out, err = self.go(store, Source({'https://x/a': A, EXTRAS[1]['url']: C}), reference=True)
        self.assertEqual(code, 2)
        self.assertIn('unavailable wheel-b', err)
        self.assertIn('failed closed at populate_reference', err)
        for forbidden in ('https://', 'environments/', 'bucket'):
            self.assertNotIn(forbidden, err)

    def test_a_locked_artifact_with_no_pinned_source_is_refused_before_capacity(self):
        lock = json.loads(json.dumps(LOCK))
        lock['foundation_test']['artifact_hashes'] = {'mystery.bin': 'ab' * 32}
        code, out, err = self.go(Store(), Source(SOURCE), reference=False, lock=lock)
        self.assertEqual(code, 2)
        self.assertIn('unavailable mystery.bin', err)

    def test_a_permission_error_is_reported_as_denied(self):
        store = Store()
        store.deny.add('put')
        code, out, err = self.go(store, Source(SOURCE), reference=False)
        self.assertEqual(code, 2)
        self.assertIn('denied', err)
        self.assertNotIn('secret-bucket', err)

    def test_verify_mode_stays_read_only_and_strict(self):
        store, source = Store(), Source(SOURCE)
        code, out, err = self.go(store, source, reference=False, mode='verify')
        self.assertEqual(code, 2)
        self.assertEqual((source.calls, store.versions), ([], {}))


if __name__ == '__main__':
    unittest.main()

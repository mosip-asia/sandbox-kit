"""The directory the reference reviews build from holds every file they read.

Regression for run 44983777911: `obs_review` failed with FileNotFoundError for the NFS CSI chart. The chart is cached under its
digest, but it is a `foundation_artifacts` row, not a `charts` row, so the cache fill never placed it, and the first stage that
reads it had never run live. These tests run the real cache fill against the real lock with a store that holds one object per
locked digest. Object content is the marker `digest:<sha>`, and `hashlib` is shimmed in the two modules involved so that the
marker hashes to its digest: every code path and name is real, only the bytes are synthetic."""
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache as ac
import reference_review_runner as rrr
import kit_environments as ke
from test_artifact_acquisition import Store

import hashlib as real_hashlib

ENV = ke.reference()['id']
CSI = 'b629c5fa9543223339952d9f7c478189c2e8f8695846f513b8d2a45ded7a5ac9'


class _Digest:
    def __init__(self, data):
        self._data = data

    def hexdigest(self):
        if self._data.startswith(b'digest:'):
            return self._data[7:].decode()
        return real_hashlib.sha256(self._data).hexdigest()


SHIM = types.SimpleNamespace(sha256=lambda data=b'': _Digest(data))


class Handle:
    """What `_fill_cache` takes from the authorization store."""
    def __init__(self, store):
        self.client, self.bucket, self.account_id = store, 'bucket', '123456789012'


def lock():
    return json.loads((KIT / 'upstream-lock.json').read_bytes())


def cache_of(lock_, extras):
    store = Store()
    entries = list(ac.expected_entries(lock_, ac.os_input_bytes(KIT))[0]) + list(extras)
    for entry in entries:
        store.seed(ac.object_key(ENV, entry['sha256']), b'digest:' + entry['sha256'].encode())
    return store


def fill(store, directory, lock_=None):
    with mock.patch.object(ac, 'hashlib', SHIM), mock.patch.object(rrr, 'hashlib', SHIM):
        rrr._fill_cache(Handle(store), ENV, lock_ or lock(), directory)


class ReferenceCacheFill(unittest.TestCase):
    def test_every_file_the_locked_artifacts_name_is_placed(self):
        lock_ = lock()
        extras = ac.reference_extra_entries(KIT)
        with tempfile.TemporaryDirectory() as directory:
            fill(cache_of(lock_, extras), directory)
            placed = {path.name for path in Path(directory).iterdir()}
        wanted = {c['cache_filename'] for c in list(lock_['charts']) + ac.supplemental_chart_rows(lock_)}
        wanted |= {r['cache_filename'] for r in lock_['foundation_artifacts'] if r.get('type') == 'chart'}
        wanted |= {e['filename'] for e in extras}
        wanted |= {r['cache_filename'] for r in lock_['foundation_artifacts'] if r.get('name') == 'helm' and r.get('platform') == 'linux-amd64'}
        self.assertEqual(sorted(wanted - placed), [])

    def test_the_nfs_csi_storage_chart_is_placed_where_the_observation_and_platform_reviews_read_it(self):
        with tempfile.TemporaryDirectory() as directory:
            fill(cache_of(lock(), ac.reference_extra_entries(KIT)), directory)
            self.assertTrue((Path(directory) / (CSI + '.tgz')).is_file())

    def test_the_storage_chart_the_reference_inputs_require_is_a_foundation_chart_row(self):
        rows = [r for r in lock()['foundation_artifacts'] if r.get('sha256') == CSI]
        self.assertEqual([(r['type'], r['cache_filename']) for r in rows], [('chart', CSI + '.tgz')])
        self.assertIn(CSI, (KIT / 'scripts/operations/reference_inputs.py').read_text())

    def test_a_missing_storage_chart_in_the_cache_fails_closed_naming_nothing_secret(self):
        store = cache_of(lock(), ac.reference_extra_entries(KIT))
        del store.versions[ac.object_key(ENV, CSI)]
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError) as caught:
            fill(store, directory)
        self.assertIn('lacks csi-driver-nfs', str(caught.exception))
        for secret in ('bucket', 'secret-key', 'environments/'):
            self.assertNotIn(secret, str(caught.exception))

    def test_a_corrupt_storage_chart_is_refused_before_it_is_placed(self):
        store = cache_of(lock(), ac.reference_extra_entries(KIT))
        store.replace_latest(ac.object_key(ENV, CSI), b'digest:' + b'0' * 64)       # right shape, wrong content
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'differs from its locked digest'):
                fill(store, directory)
            self.assertFalse((Path(directory) / (CSI + '.tgz')).exists())

    def test_the_storage_chart_the_builders_name_must_be_a_placed_foundation_chart(self):
        sha = 'a' * 64
        lock_ = {'foundation_artifacts': [{'type': 'chart', 'name': 'csi', 'sha256': sha, 'url': 'https://x/c', 'cache_filename': sha + '.tgz'}],
                 'foundation_test': {'artifact_hashes': {'csi.tgz': 'c' * 64}}}
        store = Store()
        store.seed(ac.object_key(ENV, sha), b'digest:' + sha.encode())
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(ac, 'hashlib', SHIM):
            with self.assertRaisesRegex(ValueError, 'storage chart named by the lock'):
                ac.materialize_foundation_charts(store, 'bucket', '123456789012', ENV, lock_, Path(directory) / 'c')

    def test_foundation_charts_only_places_chart_rows_and_rejects_odd_entries(self):
        sha = 'a' * 64
        lock_ = {'foundation_artifacts': [
            {'type': 'tool', 'name': 'helm', 'sha256': 'b' * 64, 'url': 'https://x/h'},
            {'type': 'chart', 'name': 'csi', 'sha256': sha, 'url': 'https://x/c', 'cache_filename': sha + '.tgz'}]}
        store = Store()
        store.seed(ac.object_key(ENV, sha), b'digest:' + sha.encode())
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(ac, 'hashlib', SHIM):
            self.assertEqual(ac.materialize_foundation_charts(store, 'bucket', '123456789012', ENV, lock_, Path(directory) / 'c'), 1)
            self.assertEqual([p.name for p in (Path(directory) / 'c').iterdir()], [sha + '.tgz'])
            lock_['foundation_artifacts'][1]['cache_filename'] = 'other.tgz'
            with self.assertRaisesRegex(ValueError, 'Unexpected foundation chart'):
                ac.materialize_foundation_charts(store, 'bucket', '123456789012', ENV, lock_, Path(directory) / 'd')


if __name__ == '__main__':
    unittest.main()

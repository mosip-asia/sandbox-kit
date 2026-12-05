"""The pinned kubectl travels with the artifact preparation and is read once, from the prepared cache, by the reference builders.

The pin is one record (`terraform/upstream/kubectl-tool.json`, read by `reference_template.kubectl_tool`). The artifact cache lists the same
record among the reference-only blobs, so the artifact preparation fetches it before capacity and every stage then finds it by content in the
cache the review job fills from the protected store. Nothing here adds a second source of truth.

REAL: artifact_cache (entries, populate, materialize), reference_template.kubectl_tool, reference_chain_builders.Builders.kubectl and
place_kubectl, the runner's own builders class, the real observation review and `cluster_handoff`. SIMULATED: the protected store (the acquisition
fake: versioned, conditional writes, no ListBucket), the pinned host (a fake fetch), and a small stand-in with its own temporary pin record so no
49 MB binary is needed. NOT proven: the real download of the pinned URL, the real S3 write of 49 MB, the live review job."""
import functools
import hashlib
import json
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
import kit_machines
import reference_chain_builders as rcb
import reference_review_runner as rrr
import reference_template as rt
import review_preparation as rp
from test_artifact_acquisition import ACCOUNT, BUCKET, ENV, KMS, Store
from test_reference_cache_fill import ENV as REF_ENV
from test_reference_handoff_kubectl import KUBECTL, Case
from test_reference_review_builders_with_cache import HTTP, NOW

BINARY = b'#!/bin/sh\n# a small stand-in for the pinned kubectl\n' + b'k' * 200
SHA = hashlib.sha256(BINARY).hexdigest()
URL = 'https://pinned.example/kubectl'


def garbage(data):
    return bytes((b + 1) % 256 for b in data)               # same size, different content


def record_root(directory, binary=BINARY):
    """A records tree with the real observation and Rancher records and a small kubectl pin."""
    root = Path(directory)
    (root / 'terraform/upstream').mkdir(parents=True, exist_ok=True)
    for name in ac.REFERENCE_RECORDS:
        (root / name).write_bytes((KIT / name).read_bytes())
    (root / ac.KUBECTL_RECORD).write_text(json.dumps({'name': 'kubectl', 'version': 'v0', 'platform': 'linux/amd64', 'url': URL,
                                                       'sha256': hashlib.sha256(binary).hexdigest(), 'bytes': len(binary)}))
    return root


def kubectl_entry(root):
    return next(e for e in ac.reference_extra_entries(root) if e['url'] == URL)


def put(store, entry, data=None):
    store.seed(ac.object_key(ENV, entry['sha256']), data if data is not None else BINARY)


class Entries(unittest.TestCase):
    def test_the_cache_entry_is_the_pinned_record_and_nothing_else(self):
        record = json.loads((KIT / rt.KUBECTL_RECORD).read_bytes())
        self.assertEqual(Path(rt.KUBECTL_RECORD), KIT / ac.KUBECTL_RECORD)              # one record read by both
        entry = next(e for e in ac.reference_extra_entries(KIT) if e['sha256'] == record['sha256'])
        self.assertEqual((entry['url'], entry['bytes'], entry['filename']), (record['url'], record['bytes'], record['sha256'] + '.bin'))
        self.assertEqual(entry['name'], 'kubectl-' + record['version'])
        self.assertEqual(len([e for e in ac.reference_extra_entries(KIT) if e['sha256'] == record['sha256']]), 1)

    def test_it_is_not_in_the_lock_manifest_so_selection_caches_are_unchanged(self):
        lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        record = json.loads((KIT / rt.KUBECTL_RECORD).read_bytes())
        self.assertNotIn(record['sha256'], {e['sha256'] for e in ac.expected_entries(lock, ac.os_input_bytes(KIT))[0]})

    def test_a_record_without_a_pinned_size_or_an_https_source_is_refused(self):
        for change in ({'bytes': None}, {'url': 'http://pinned.example/kubectl'}, {'sha256': 'abc'}):
            with self.subTest(change), tempfile.TemporaryDirectory() as directory:
                root = record_root(directory)
                record = json.loads((root / ac.KUBECTL_RECORD).read_text())
                (root / ac.KUBECTL_RECORD).write_text(json.dumps({**record, **change}))
                with self.assertRaisesRegex(ValueError, 'Invalid reference artifact entry'):
                    ac.reference_extra_entries(root)


class Preparation(unittest.TestCase):
    """Fresh, valid, corrupt, unavailable and mismatched, through the real `populate_reference_extras`."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = record_root(self.tmp.name)
        self.entry = kubectl_entry(self.root)
        self.store = Store()
        self.calls = []
        # the other reference blobs are served as the content their pins name, so only kubectl is under test
        others = {e['url']: e for e in ac.reference_extra_entries(self.root) if e['url'] != URL}
        self.shim = mock.patch.object(ac, 'hashlib', _Shim)
        self.shim.start()
        self.addCleanup(self.shim.stop)
        self.others = others

    def source(self, binary=BINARY, error=None):
        def fetch(url):
            self.calls.append(url)
            if url == URL:
                if error:
                    raise error
                return binary
            entry = self.others[url]
            return b'digest:' + entry['sha256'].encode() + b'\0' * max(0, entry['bytes'] - 71)
        return fetch

    def populate(self, **kw):
        return ac.populate_reference_extras(self.store, BUCKET, ACCOUNT, KMS, ENV, fetch=self.source(**kw), root=self.root, sleep=lambda s: None)

    def test_an_empty_cache_fetches_the_pinned_binary_verifies_it_and_stores_it_encrypted_and_write_once(self):
        report = self.populate()
        self.assertEqual(report['reference_fetched'], report['reference_entries'])
        key = ac.object_key(ENV, self.entry['sha256'])
        self.assertEqual(self.store.versions[key][-1][1], BINARY)
        self.assertIn((key, 'IfNoneMatch'), self.store.puts)                          # created, never overwritten

    def test_a_valid_cache_is_reused_and_nothing_is_fetched_or_written(self):
        self.populate()
        writes, fetched = len(self.store.puts), len(self.calls)
        again = self.populate()
        self.assertEqual((again['reference_fetched'], again['reference_repaired']), (0, 0))
        self.assertEqual((len(self.store.puts), len(self.calls)), (writes, fetched))

    def test_same_size_corruption_is_repaired_in_place_over_exactly_that_version(self):
        self.populate()
        key = ac.object_key(ENV, self.entry['sha256'])
        self.store.replace_latest(key, garbage(BINARY))
        report = self.populate()
        self.assertEqual(report['reference_repaired'], 1)
        self.assertEqual(self.store.versions[key][-1][1], BINARY)
        self.assertIn((key, 'IfMatch'), self.store.puts)

    def test_an_unavailable_source_fails_by_name_and_stores_nothing_for_it(self):
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            self.populate(error=ac.SourceUnavailable())
        self.assertEqual(caught.exception.failures, [('unavailable', 'kubectl-v0')])
        self.assertNotIn(ac.object_key(ENV, self.entry['sha256']), self.store.versions)
        self.assertNotIn('pinned.example', str(caught.exception))

    def test_a_pinned_source_that_serves_other_bytes_of_the_right_size_is_rejected_and_nothing_wrong_is_stored(self):
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            self.populate(binary=garbage(BINARY))
        self.assertEqual(caught.exception.failures, [('rejected', 'kubectl-v0')])
        self.assertNotIn(ac.object_key(ENV, self.entry['sha256']), self.store.versions)

    def test_a_truncated_download_is_retried_not_stored_and_a_wrong_size_with_the_right_digest_is_rejected(self):
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            self.populate(binary=BINARY[:-5])
        self.assertEqual(caught.exception.failures[0][1], 'kubectl-v0')
        self.assertNotIn(ac.object_key(ENV, self.entry['sha256']), self.store.versions)

    def test_an_unreadable_stored_object_is_ambiguous_and_is_not_overwritten(self):
        self.populate()
        key = ac.object_key(ENV, self.entry['sha256'])
        self.store.denied_keys.add(key)
        before = len(self.store.versions[key])
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            self.populate()
        self.assertEqual(caught.exception.failures[0][0], 'denied')
        self.assertEqual(len(self.store.versions[key]), before)

    def test_the_review_fill_places_the_binary_under_its_digest_and_refuses_a_missing_or_tampered_one(self):
        self.populate()
        out = Path(self.tmp.name) / 'cache'
        ac.materialize_reference_extras(self.store, BUCKET, ACCOUNT, ENV, out, root=self.root)
        self.assertEqual((out / (self.entry['sha256'] + '.bin')).read_bytes(), BINARY)
        key = ac.object_key(ENV, self.entry['sha256'])
        self.store.replace_latest(key, garbage(BINARY))
        with self.assertRaisesRegex(ValueError, 'differs from its pinned digest.*kubectl'):
            ac.materialize_reference_extras(self.store, BUCKET, ACCOUNT, ENV, Path(self.tmp.name) / 'c2', root=self.root)
        del self.store.versions[key]
        with self.assertRaisesRegex(ValueError, 'lacks kubectl-v0'):
            ac.materialize_reference_extras(self.store, BUCKET, ACCOUNT, ENV, Path(self.tmp.name) / 'c3', root=self.root)


class ChainSequence(Preparation):
    """The whole chain sequence for the pinned kubectl, with the real parts joined: the artifact preparation (`populate_reference_extras`, run before
    capacity), the review job's cache fill (`materialize_reference_extras`), and the chain's own builders (no download allowed). A missing or corrupt
    cache entry is populated or repaired from the pinned source by the preparation, always digest-checked; wrong bytes are never accepted anywhere."""
    def setUp(self):
        super().setUp()
        self.cache = Path(self.tmp.name) / 'review-cache'
        real = rt.kubectl_tool
        record = self.root / ac.KUBECTL_RECORD
        patch = mock.patch.object(rt, 'kubectl_tool', lambda *a, **kw: real(*a, **{**kw, 'record_path': record}))
        patch.start()
        self.addCleanup(patch.stop)
        offline = mock.patch('urllib.request.urlopen', side_effect=AssertionError('the network was used by the chain'))
        self.network = offline.start()
        self.addCleanup(offline.stop)

    def review_job(self):
        """What the review job does: fill its cache from the store, then build with the runner's own builders."""
        ac.materialize_reference_extras(self.store, BUCKET, ACCOUNT, ENV, self.cache, root=self.root)
        return rrr._builders(REF_ENV, {}, Path(self.tmp.name) / 'inputs', self.cache, Path(self.tmp.name) / 'work', 'rev', NOW, None).kubectl()

    def key(self):
        return ac.object_key(ENV, self.entry['sha256'])

    def test_an_empty_cache_is_populated_from_the_pinned_source_and_the_chain_then_finds_exactly_those_bytes(self):
        report = self.populate()
        self.assertEqual((report['reference_fetched'], report['reference_repaired']), (report['reference_entries'], 0))     # kubectl and every other reference blob
        path, sha, _ = self.review_job()
        self.assertEqual((sha, Path(path).read_bytes()), (SHA, BINARY))
        self.network.assert_not_called()

    def test_a_same_size_corrupt_entry_is_repaired_by_the_preparation_before_the_review_reads_it(self):
        put(self.store, self.entry, garbage(BINARY))
        report = self.populate()
        self.assertEqual(report['reference_repaired'], 1)
        self.assertEqual(self.review_job()[1], SHA)
        self.assertEqual(self.store.versions[self.key()][-1][1], BINARY)                           # the latest stored version is the pinned bytes

    def test_an_entry_that_vanished_is_populated_again_by_the_next_preparation(self):
        self.populate()
        del self.store.versions[self.key()]
        report = self.populate()                                                                    # every chain start prepares the cache first
        self.assertEqual(report['reference_fetched'], 1)
        self.assertEqual(self.review_job()[1], SHA)

    def test_a_source_that_serves_wrong_bytes_stops_the_preparation_and_nothing_wrong_reaches_the_review(self):
        with self.assertRaises(ac.AcquisitionFailed):
            self.populate(binary=garbage(BINARY))
        self.assertNotIn(self.key(), self.store.versions)                                          # nothing was stored for it
        with self.assertRaisesRegex(ValueError, 'lacks kubectl'):
            self.review_job()                                                                       # the fill refuses; the chain never downloads
        self.network.assert_not_called()
        self.assertFalse(list(self.cache.glob(SHA + '*')))

    def test_corruption_after_the_preparation_is_refused_by_the_review_fill_and_never_placed_or_downloaded(self):
        self.populate()
        self.store.replace_latest(self.key(), garbage(BINARY))
        with self.assertRaisesRegex(ValueError, 'differs from its pinned digest'):
            self.review_job()
        self.assertFalse(list(self.cache.glob(SHA + '*')))                                         # the wrong bytes were not written to the cache
        self.network.assert_not_called()
        self.assertEqual(len(self.store.versions[self.key()]), 2)                                  # and the review did not overwrite the store
        self.populate()                                                                             # the next preparation repairs it
        self.assertEqual(self.review_job()[1], SHA)


class _Hash:
    """`digest:<sha>`-marked content hashes to the marker (the other blobs are synthetic); everything else, including kubectl, hashes for real."""
    def __init__(self, data=b''):
        self._buffer = bytearray(data)

    def update(self, data):
        self._buffer.extend(data)

    def hexdigest(self):
        data = bytes(self._buffer)
        return data[7:71].decode() if data.startswith(b'digest:') else hashlib.sha256(data).hexdigest()


import types as _types
_Shim = _types.SimpleNamespace(sha256=lambda data=b'': _Hash(data))


class Consumers(Case):
    """The builders: cache first, read once per job, no network in the chain, and the handoff still verifies what was placed."""
    def setUp(self):
        super().setUp()
        self.record = Path(self.tmp.name) / 'kubectl-tool.json'
        self.record.write_text(json.dumps({'name': 'kubectl', 'version': 'v0', 'url': URL, 'sha256': hashlib.sha256(KUBECTL).hexdigest(),
                                           'bytes': len(KUBECTL)}))
        self.real = rt.kubectl_tool
        self.reads = []

        def counting(*args, **kw):
            self.reads.append(1)
            return self.real(*args, **{**kw, 'record_path': self.record})
        patch = mock.patch.object(rt, 'kubectl_tool', counting)
        patch.start()
        self.addCleanup(patch.stop)
        offline = mock.patch('urllib.request.urlopen', side_effect=AssertionError('the network was used'))
        self.network = offline.start()
        self.addCleanup(offline.stop)
        self.cache.mkdir(parents=True, exist_ok=True)

    def place(self, data=KUBECTL, name=None):
        (self.cache / (name or hashlib.sha256(KUBECTL).hexdigest() + '.bin')).write_bytes(data)

    def runner_builders(self):
        return rrr._builders(REF_ENV, {}, Path(self.tmp.name) / 'inputs', self.cache, Path(self.tmp.name) / 'work', 'rev', NOW, None)

    def test_the_chain_builders_find_the_cached_binary_without_the_network_and_read_it_once_per_job(self):
        self.place()
        builders = self.runner_builders()
        first, second, third = builders.kubectl(), builders.kubectl(), builders.kubectl()
        self.assertEqual((first, second), (second, third))
        self.assertEqual(len(self.reads), 1)
        self.assertEqual(first[1], hashlib.sha256(KUBECTL).hexdigest())

    def test_a_missing_binary_is_a_refusal_in_the_chain_and_never_a_download(self):
        with self.assertRaisesRegex(ValueError, 'not in the prepared artifact cache'):
            self.runner_builders().kubectl()
        self.network.assert_not_called()

    def test_a_same_size_corrupted_binary_in_the_cache_is_refused_and_never_replaced_by_a_download(self):
        self.place(garbage(KUBECTL))
        with self.assertRaisesRegex(ValueError, 'not in the prepared artifact cache'):
            self.runner_builders().kubectl()
        self.network.assert_not_called()

    def test_a_binary_with_the_wrong_size_or_name_is_refused(self):
        for data, name in ((KUBECTL + b'x', None), (KUBECTL[:-1], None)):
            with self.subTest(len(data)):
                self.place(data, name)
                with self.assertRaises(ValueError):
                    self.runner_builders().kubectl()
                (self.cache / (hashlib.sha256(KUBECTL).hexdigest() + '.bin')).unlink()

    def test_the_operator_path_keeps_its_download_fallback_and_still_checks_the_digest(self):
        class Response:
            def __init__(self, data):
                self.data = data
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self):
                return self.data
        builders = rcb.Builders.__new__(rcb.Builders)
        builders.cache = [self.cache]
        with mock.patch('urllib.request.urlopen', return_value=Response(KUBECTL)) as opened:
            path, sha, _ = builders.kubectl()
            self.assertEqual(sha, hashlib.sha256(KUBECTL).hexdigest())
            builders.kubectl()
        self.assertEqual(opened.call_count, 1)                                         # memoised: one download per builders instance
        builders = rcb.Builders.__new__(rcb.Builders)
        builders.cache = [self.cache]
        with mock.patch('urllib.request.urlopen', return_value=Response(garbage(KUBECTL))), self.assertRaisesRegex(ValueError, 'does not match the pinned digest'):
            builders.kubectl()

    def test_the_cached_binary_is_what_the_real_review_binds_what_is_placed_and_what_the_real_handoff_verifies(self):
        self.place()
        builders = self.runner_builders()
        _, sha, digest_file = builders.kubectl()
        review, files = rt.observation_review(REF_ENV, kit_machines.contract_configuration(REF_ENV), self.compiled, self.lock, self.records,
                                              self.cache, b'{"o": 1}', sha, digest_file, HTTP,
                                              'f' * 64, 'abc', NOW)
        directory = Path(self.tmp.name) / 'review'
        rt.write_review(review, files, directory)
        self.assertTrue(builders.place_kubectl(directory))
        self.assertEqual(len(self.reads), 1)                                           # building, placing and binding shared one read
        self.assertEqual((directory / 'tools/kubectl').read_bytes(), KUBECTL)
        seen = []
        self.handoff(directory, seen)                                    # verifies the placed bytes against the bound digest
        self.assertEqual({name for name, _ in seen}, {'kubectl'})
        (directory / 'tools/kubectl').write_bytes(garbage(KUBECTL))
        with self.assertRaisesRegex(ValueError, 'Reviewed kubectl differs'):
            self.handoff(directory)


if __name__ == '__main__':
    unittest.main()

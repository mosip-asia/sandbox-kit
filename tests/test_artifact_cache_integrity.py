"""A cached artifact is trusted only by its content: same-size corruption is found and repaired before capacity, a denied or
raced repair fails closed, verification is parallel but bounded and streamed, and every consumer still verifies before use.

Size, ETag and name are never accepted as proof. The only size shortcut is negative (a listed size that differs from a pinned size
already proves the object wrong)."""
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache as ac
from test_artifact_acquisition import (A, B, C, BUCKET, ACCOUNT, ENV, ENTRIES, BLOBS, KMS, Source, Store, UNSIZED, UNSIZED_BLOBS, entry,
                                       key, run, sha)

ALL = ENTRIES + [UNSIZED]
ALL_BLOBS = {**BLOBS, **UNSIZED_BLOBS}


def filled():
    store = Store()
    run(store, Source(ALL_BLOBS), entries=ALL)
    return store


def same_size_garbage(data):
    return bytes(b ^ 0xFF for b in data)            # exactly the same length, nothing in common


class SameSizeCorruption(unittest.TestCase):
    def test_every_kind_of_same_size_corruption_is_found_and_repaired_before_use(self):
        for item, good in zip(ALL, (A, B, C, b'unsized-artifact')):
            with self.subTest(artifact=item['name']):
                store = filled()
                bad = same_size_garbage(good)
                self.assertEqual(len(bad), len(good))
                store.replace_latest(key(item), bad)
                report = run(store, Source(ALL_BLOBS), entries=ALL)
                self.assertEqual((report['repaired'], report['repaired_names'], report['reused']), (1, [item['name']], 3))
                self.assertEqual(store.versions[key(item)][-1][1], good)
                self.assertEqual(store.puts[-1], (key(item), 'IfMatch'))

    def test_all_artifacts_corrupt_at_once_are_all_repaired(self):
        store = filled()
        for item, good in zip(ALL, (A, B, C, b'unsized-artifact')):
            store.replace_latest(key(item), same_size_garbage(good))
        report = run(store, Source(ALL_BLOBS), entries=ALL)
        self.assertEqual(report['repaired'], 4)
        for item, good in zip(ALL, (A, B, C, b'unsized-artifact')):
            self.assertEqual(store.versions[key(item)][-1][1], good)

    def test_the_repair_is_conditioned_on_the_etag_of_the_object_that_was_hashed(self):
        store = filled()
        store.replace_latest(key(ENTRIES[0]), same_size_garbage(A))
        bad_etag = store.versions[key(ENTRIES[0])][-1][0]
        conditions = []
        original = store.put_object
        store.put_object = lambda **kw: (conditions.append(kw.get('IfMatch')), original(**kw))[1]
        run(store, Source(ALL_BLOBS), entries=[ENTRIES[0]])
        self.assertEqual(conditions, [bad_etag])

    def test_a_listed_size_and_a_right_looking_name_are_not_proof(self):
        store = filled()
        store.replace_latest(key(ENTRIES[1]), same_size_garbage(B))
        listing = store.list_object_versions(Prefix='environments/%s/cache/artifacts/' % ENV)['Versions']
        row = next(r for r in listing if r['Key'] == key(ENTRIES[1]) and r['IsLatest'])
        self.assertEqual(row['Size'], ENTRIES[1]['bytes'])                  # the size matches the pin
        report = run(store, Source(ALL_BLOBS), entries=[ENTRIES[1]])
        self.assertEqual(report['repaired'], 1)

    def test_the_chain_prepare_step_hashes_every_cached_object(self):
        store = filled()
        before = len(store.gets)
        report = run(store, Source({}), entries=ALL)
        self.assertEqual((report['objects_hashed'], len(store.gets) - before, report['reused']), (4, 4, 4))

    def test_a_wrong_size_proves_corruption_without_a_read(self):
        store = filled()
        store.replace_latest(key(ENTRIES[0]), b'short')
        before = len(store.gets)
        report = run(store, Source(ALL_BLOBS), entries=[ENTRIES[0]])
        self.assertEqual(report['repaired'], 1)
        self.assertEqual(report['objects_hashed'], 0)
        self.assertEqual(len(store.gets) - before, 1)                    # only the read-back of the repaired object

    def test_a_pinned_source_that_cannot_repair_leaves_the_corrupt_object_and_fails_closed(self):
        store = filled()
        bad = same_size_garbage(A)
        store.replace_latest(key(ENTRIES[0]), bad)
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, Source({}), entries=[ENTRIES[0]])
        self.assertEqual(caught.exception.failures, [('unavailable', 'a')])
        self.assertEqual(store.versions[key(ENTRIES[0])][-1][1], bad)


class DeniedRepair(unittest.TestCase):
    def test_a_denied_repair_write_fails_closed_and_leaves_the_object_untouched(self):
        store = filled()
        bad = same_size_garbage(A)
        store.replace_latest(key(ENTRIES[0]), bad)
        store.deny.add('put')
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, Source(ALL_BLOBS), entries=ALL)
        self.assertEqual(caught.exception.failures, [('denied', 'a')])
        self.assertEqual(store.versions[key(ENTRIES[0])][-1][1], bad)
        self.assertNotIn('secret', str(caught.exception) + repr(caught.exception.report))

    def test_a_denied_read_during_verification_stops_everything_before_any_fetch_or_write(self):
        store = filled()
        store.denied_keys.add(key(ENTRIES[1]))
        source = Source(ALL_BLOBS)
        puts = len(store.puts)
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, source, entries=ALL)
        self.assertEqual(caught.exception.failures, [('denied', 'b')])
        self.assertEqual((source.calls, len(store.puts)), ([], puts))

    def test_a_denied_listing_stops_before_anything(self):
        store = filled()
        store.deny.add('list')
        source = Source(ALL_BLOBS)
        with self.assertRaises(Exception):
            run(store, source, entries=ALL)
        self.assertEqual(source.calls, [])


class ConcurrentReplacement(unittest.TestCase):
    def test_a_corrupt_object_repaired_by_someone_else_before_our_write_is_reused_not_overwritten(self):
        store = filled()
        store.replace_latest(key(ENTRIES[0]), same_size_garbage(A))
        store.before_put = lambda s: s.replace_latest(key(ENTRIES[0]), A)
        report = run(store, Source(ALL_BLOBS), entries=[ENTRIES[0]])
        self.assertEqual((report['reused'], report['repaired']), (1, 0))
        self.assertEqual(store.versions[key(ENTRIES[0])][-1][1], A)

    def test_a_corrupt_object_replaced_by_other_corrupt_bytes_before_our_write_is_ambiguous_and_untouched(self):
        store = filled()
        store.replace_latest(key(ENTRIES[0]), same_size_garbage(A))
        other = b'X' * len(A)
        store.before_put = lambda s: s.replace_latest(key(ENTRIES[0]), other)
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, Source(ALL_BLOBS), entries=[ENTRIES[0]])
        self.assertEqual(caught.exception.failures, [('ambiguous', 'a')])
        self.assertEqual(store.versions[key(ENTRIES[0])][-1][1], other)

    def test_an_object_replaced_after_the_listing_is_judged_by_what_was_actually_read(self):
        store = filled()
        store.before_get = lambda s: s.replace_latest(key(ENTRIES[0]), same_size_garbage(A))
        store.get_delay = 0
        report = run(store, Source(ALL_BLOBS), entries=[ENTRIES[0]], workers=1)
        self.assertEqual(report['repaired'], 1)
        self.assertEqual(store.versions[key(ENTRIES[0])][-1][1], A)

    def test_an_object_replaced_by_valid_bytes_between_listing_and_read_is_reused(self):
        store = filled()
        store.replace_latest(key(ENTRIES[0]), same_size_garbage(A))
        store.before_get = lambda s: s.replace_latest(key(ENTRIES[0]), A)
        self.assertEqual(run(store, Source({}), entries=[ENTRIES[0]], workers=1)['reused'], 1)

    def test_a_valid_object_replaced_after_preparation_is_caught_by_the_consumer(self):
        store = filled()
        run(store, Source({}), entries=ENTRIES)                          # preparation passes
        store.replace_latest(key(ENTRIES[0]), same_size_garbage(A))      # replaced afterwards, same size
        lock = {'charts': [{'chart': 'a', 'version': '1', 'sha256': sha(A), 'bytes': len(A), 'url': 'https://x/a', 'cache_filename': sha(A) + '.tgz'}],
                'foundation_artifacts': []}
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(ValueError, 'differs from its locked digest'):
            ac.materialize_charts(store, BUCKET, ACCOUNT, ENV, lock, Path(directory) / 'c')


class BoundedParallelVerification(unittest.TestCase):
    def many(self, count=12):
        blobs = {}
        entries = []
        for index in range(count):
            data = ('artifact-number-%03d' % index).encode()
            item = entry('n%03d' % index, data)
            entries.append(item)
            blobs[item['url']] = data
        store = Store()
        run(store, Source(blobs), entries=entries)
        return store, entries, blobs

    def test_reads_run_in_parallel_but_never_exceed_the_worker_bound(self):
        store, entries, _ = self.many()
        store.get_delay = 0.02
        store.max_inflight = 0
        run(store, Source({}), entries=entries, workers=4)
        self.assertGreater(store.max_inflight, 1)
        self.assertLessEqual(store.max_inflight, 4)

    def test_one_worker_is_sequential_and_gives_the_same_result(self):
        store, entries, blobs = self.many()
        store.max_inflight = 0
        sequential = run(store, Source({}), entries=entries, workers=1)
        self.assertEqual(store.max_inflight, 1)
        parallel = run(store, Source({}), entries=entries, workers=8)
        for key_ in ('reused', 'fetched', 'repaired', 'objects_hashed', 'failed'):
            self.assertEqual(sequential[key_], parallel[key_])

    def test_corruption_is_found_and_repaired_whatever_the_worker_count(self):
        for workers in (1, 3, 16):
            store, entries, blobs = self.many()
            for item in entries[::3]:
                store.replace_latest(key(item), same_size_garbage(blobs[item['url']]))
            report = run(store, Source(blobs), entries=entries, workers=workers)
            self.assertEqual(report['repaired'], len(entries[::3]), workers)
            for item in entries:
                self.assertEqual(store.versions[key(item)][-1][1], blobs[item['url']])

    def test_verification_streams_in_bounded_chunks_and_closes_every_body(self):
        store, entries, _ = self.many(3)
        store.read_sizes.clear()
        run(store, Source({}), entries=entries, workers=2)
        self.assertTrue(store.read_sizes)
        self.assertTrue(all(isinstance(size, int) and 0 < size <= ac.CHUNK for size in store.read_sizes))

    def test_a_failing_worker_does_not_hide_the_others_and_blocks_all_writes(self):
        store, entries, blobs = self.many()
        store.denied_keys.update({key(entries[2]), key(entries[7])})
        puts = len(store.puts)
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, Source(blobs), entries=entries, workers=8)
        self.assertEqual(sorted(caught.exception.failures), [('denied', 'n002'), ('denied', 'n007')])
        self.assertEqual(len(store.puts), puts)

    def test_the_worker_count_is_reported(self):
        store, entries, _ = self.many(3)
        self.assertEqual(run(store, Source({}), entries=entries, workers=5)['workers'], 5)


class EveryConsumerVerifiesBeforeUse(unittest.TestCase):
    """Preparation does not replace consumer checks: each reader of the cache hashes what it read before using it."""
    READERS = {'artifact_cache.py', 'hosts_apply.py', 'hosts_review_runner.py', 'mosip_review_runner.py',
               'platform_review_runner.py', 'reference_review_runner.py'}

    def test_no_new_reader_of_the_cache_appears_without_review(self):
        found = {path.name for path in (KIT / 'scripts/operations').glob('*.py')
                 if re.search(r'object_key\(|artifact_cache\._read\(', path.read_text())}
        self.assertEqual(found, self.READERS)

    def test_each_direct_read_is_followed_by_a_digest_comparison_before_the_bytes_are_used(self):
        for name in ('hosts_apply.py', 'mosip_review_runner.py', 'platform_review_runner.py', 'reference_review_runner.py'):
            lines = (KIT / 'scripts/operations' / name).read_text().splitlines()
            for index, line in enumerate(lines):
                if 'artifact_cache._read(' in line:
                    window = '\n'.join(lines[index + 1:index + 4])
                    self.assertRegex(window, r'(hexdigest\(\)|_sha\()', name + ': ' + line.strip())
                    self.assertRegex(window, r'!=', name + ': ' + line.strip())

    def test_materialize_functions_reject_same_size_corruption(self):
        store = filled()
        store.replace_latest(key(ENTRIES[0]), same_size_garbage(A))
        lock = {'charts': [{'chart': 'a', 'version': '1', 'sha256': sha(A), 'bytes': len(A), 'url': 'https://x/a', 'cache_filename': sha(A) + '.tgz'}],
                'foundation_artifacts': []}
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(ValueError, 'differs from its locked digest'):
            ac.materialize_charts(store, BUCKET, ACCOUNT, ENV, lock, Path(directory) / 'c')
        records = Path(tempfile.mkdtemp())
        (records / 'terraform/upstream').mkdir(parents=True)
        (records / ac.REFERENCE_RECORDS[0]).write_text(json.dumps({'charts': [
            {'name': 'x', 'version': '1', 'url': 'https://x/x', 'sha256': sha(A), 'bytes': len(A)}]}))
        (records / ac.REFERENCE_RECORDS[1]).write_text(json.dumps({'wheels': []}))
        (records / ac.KUBECTL_RECORD).write_text(json.dumps({'name': 'kubectl', 'version': 'v1', 'url': 'https://x/k', 'sha256': sha(B), 'bytes': len(B)}))
        store.seed(key(entry('kubectl', B)), B)
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(ValueError, 'differs from its pinned digest'):
            ac.materialize_reference_extras(store, BUCKET, ACCOUNT, ENV, Path(directory) / 'c', root=records)

    def test_hosts_restore_rejects_same_size_corruption(self):
        import hosts_apply
        import review_preparation
        store = filled()
        store.replace_latest(key(ENTRIES[0]), same_size_garbage(A))
        store.bucket, store.account_id = BUCKET, ACCOUNT
        store.client = store
        review = {'stages': {'hosts': {'bound_files': [
            {'path': review_preparation.BUNDLE + 'artifacts/a.bin', 'sha256': sha(A), 'private': False}]}}}
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(ValueError, 'differs from its locked digest'):
            hosts_apply.restore_artifacts(review, store, ENV, directory, review_preparation.BUNDLE)


if __name__ == '__main__':
    unittest.main()

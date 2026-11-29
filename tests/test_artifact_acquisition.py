"""Cache-first artifact acquisition: reuse after verification, controlled fetch on a miss, explicit repair, fail closed.

Every scenario runs the real `artifact_cache` functions against a fake store that behaves like the protected S3 bucket (write
once, conditional overwrite by ETag, versions, listing without ListBucket) and a fake source. Nothing touches a network."""
import hashlib
import http.client
import io
import json
from pathlib import Path
import sys
import threading
import time
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache as ac

ENV, BUCKET, ACCOUNT, KMS = 'e1', 'bucket', '123456789012', 'arn:aws:kms:ap-south-1:123456789012:key/k'
SECRET_URL = 'https://downloads.example/path-with-token-123/blob.bin'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class StoreError(Exception):
    def __init__(self, code):
        super().__init__('An error occurred (%s) bucket=secret-bucket key=secret-key' % code)
        self.code = code


class Body:
    """A streamed object body that records how it was read, so a test can prove nothing reads the whole object at once."""
    def __init__(self, data, sizes):
        self._data, self._sizes, self.closed = io.BytesIO(data), sizes, False

    def read(self, size=-1):
        self._sizes.append(size)
        return self._data.read(size)

    def close(self):
        self.closed = True


class Store:
    """Versioned, SSE-KMS, conditional-write store. `before_put` / `before_get` let a test run a competing writer first."""
    def __init__(self):
        self.versions = {}      # key -> list of (etag, bytes); last is latest
        self.counter = 0
        self.puts, self.gets = [], []
        self.deny = set()       # operations that raise AccessDenied: 'put', 'get', 'list'
        self.before_put = None
        self.before_get = None
        self.unreadable = set()
        self.denied_keys = set()
        self.read_sizes = []
        self.get_delay = 0.0
        self.inflight = self.max_inflight = 0
        self._lock = threading.Lock()

    def _etag(self):
        with self._lock:
            self.counter += 1
            return '"etag-%d"' % self.counter

    def seed(self, key, data):
        self.versions.setdefault(key, []).append((self._etag(), data))

    def replace_latest(self, key, data):
        """Another writer replaces the object: a new version with a new ETag."""
        self.versions[key].append((self._etag(), data))

    def put_object(self, **kw):
        if kw['ServerSideEncryption'] != 'aws:kms' or kw['SSEKMSKeyId'] != KMS or ('IfMatch' in kw) == ('IfNoneMatch' in kw):
            raise AssertionError('writes must be encrypted and carry exactly one condition')
        if 'put' in self.deny:
            raise StoreError('AccessDenied')
        key = kw['Key']
        if self.before_put:
            hook, self.before_put = self.before_put, None
            hook(self)
        latest = self.versions.get(key, [])
        if 'IfNoneMatch' in kw and latest:
            raise StoreError('PreconditionFailed')
        if 'IfMatch' in kw and (not latest or latest[-1][0] != kw['IfMatch']):
            raise StoreError('PreconditionFailed')
        self.puts.append((key, 'IfMatch' if 'IfMatch' in kw else 'IfNoneMatch'))
        self.versions.setdefault(key, []).append((self._etag(), kw['Body']))

    def get_object(self, **kw):
        key = kw['Key']
        with self._lock:
            self.inflight += 1
            self.max_inflight = max(self.max_inflight, self.inflight)
        try:
            if self.get_delay:
                time.sleep(self.get_delay)
            if self.before_get:
                hook, self.before_get = self.before_get, None
                hook(self)
            if 'get' in self.deny or key in self.unreadable or key in self.denied_keys:
                raise StoreError('AccessDenied')
            if key not in self.versions:
                raise StoreError('AccessDenied')        # no ListBucket: a missing key looks like a denied one
            self.gets.append(key)
            etag, data = self.versions[key][-1]
            return {'Body': Body(data, self.read_sizes), 'ETag': etag}
        finally:
            with self._lock:
                self.inflight -= 1

    def list_object_versions(self, **kw):
        if 'list' in self.deny:
            raise StoreError('AccessDenied')
        rows = []
        for key, history in sorted(self.versions.items()):
            if key.startswith(kw['Prefix']):
                for index, (etag, data) in enumerate(history):
                    rows.append({'Key': key, 'ETag': etag, 'Size': len(data), 'IsLatest': index == len(history) - 1, 'VersionId': 'v%d' % index})
        return {'Versions': rows, 'IsTruncated': False}


class Source:
    def __init__(self, blobs):
        self.blobs, self.calls, self.script = blobs, [], {}

    def __call__(self, url):
        self.calls.append(url)
        queue = self.script.get(url)
        if queue:
            step = queue.pop(0)
            if isinstance(step, BaseException):
                raise step
            if step is not None:
                return step
        if url not in self.blobs:
            raise ac.SourceUnavailable()
        return self.blobs[url]


def entry(name, data, **extra):
    return {'name': name, 'sha256': sha(data), 'bytes': len(data), 'url': 'https://x/' + name, **extra}


A, B, C = b'artifact-a', b'artifact-b-bytes', b'artifact-c'
ENTRIES = [entry('a', A), entry('b', B), entry('c', C)]
BLOBS = {e['url']: d for e, d in zip(ENTRIES, (A, B, C))}


def run(store, source, entries=ENTRIES, **kw):
    kw.setdefault('sleep', lambda seconds: None)
    return ac.acquire_entries(store, BUCKET, ACCOUNT, KMS, ENV, entries, fetch=source, **kw)


def key(item):
    return ac.object_key(ENV, item['sha256'])


class Acquire(unittest.TestCase):
    def test_empty_cache_fetches_every_artifact_once_and_stores_it_encrypted(self):
        store, source = Store(), Source(BLOBS)
        report = run(store, source)
        self.assertEqual((report['fetched'], report['reused'], report['repaired']), (3, 0, 0))
        self.assertEqual(sorted(source.calls), sorted(BLOBS))
        self.assertEqual({k for k, _ in store.puts}, {key(e) for e in ENTRIES})
        self.assertTrue(all(condition == 'IfNoneMatch' for _, condition in store.puts))

    def test_the_report_says_where_the_time_went_with_public_names_only(self):
        ticks = iter(range(0, 1000, 3))
        report = run(Store(), Source(BLOBS), clock=lambda: next(ticks))
        self.assertEqual(set(report['seconds']), {'reused', 'fetched', 'repaired', 'failed'})
        self.assertGreater(report['seconds']['fetched'], 0)
        self.assertGreater(report['elapsed_seconds'], 0)
        self.assertEqual({name for name, _ in report['slowest']}, {'a', 'b', 'c'})
        self.assertLessEqual(len(report['slowest']), 5)

    def test_a_valid_cache_hit_downloads_nothing_and_writes_nothing(self):
        store, source = Store(), Source(BLOBS)
        run(store, source)
        before = (list(store.puts), [])
        again = run(store, Source({}))
        self.assertEqual((again['reused'], again['fetched']), (3, 0))
        self.assertEqual(store.puts, before[0])

    def test_a_partial_cache_fetches_only_the_missing_artifacts(self):
        store, source = Store(), Source(BLOBS)
        store.seed(key(ENTRIES[0]), A)
        report = run(store, source)
        self.assertEqual((report['reused'], report['fetched']), (1, 2))
        self.assertEqual(sorted(source.calls), sorted([ENTRIES[1]['url'], ENTRIES[2]['url']]))
        self.assertEqual(report['fetched_names'], ['b', 'c'])

    def test_duplicate_entries_are_not_a_reason_to_fetch_twice(self):
        store, source = Store(), Source(BLOBS)
        run(store, source, entries=[ENTRIES[0], ENTRIES[0]])
        self.assertEqual(source.calls.count(ENTRIES[0]['url']), 1)

    def test_a_cached_object_with_a_wrong_digest_is_repaired_over_exactly_that_version(self):
        store, source = Store(), Source(BLOBS)
        store.seed(key(ENTRIES[0]), b'artifact-X')           # same size, wrong content
        bad_etag = store.versions[key(ENTRIES[0])][-1][0]
        report = run(store, source, entries=[ENTRIES[0]])
        self.assertEqual((report['repaired'], report['fetched']), (1, 0))
        self.assertEqual(store.puts, [(key(ENTRIES[0]), 'IfMatch')])
        self.assertEqual(store.versions[key(ENTRIES[0])][-1][1], A)
        self.assertNotEqual(store.versions[key(ENTRIES[0])][-1][0], bad_etag)
        self.assertEqual(report['superseded'], 0)
        # The superseded version stays in the bucket history and is reported, never read.
        self.assertEqual(run(store, Source({}), entries=[ENTRIES[0]])['superseded'], 1)

    def test_a_cached_object_with_the_wrong_size_is_repaired_without_being_read(self):
        store, source = Store(), Source(BLOBS)
        store.seed(key(ENTRIES[0]), b'short')
        gets_before = len(store.gets)
        report = run(store, source, entries=[ENTRIES[0]])
        self.assertEqual(report['repaired'], 1)
        self.assertEqual(len(store.gets), gets_before + 1)      # only the read-back of the repaired object

    def test_a_corrupt_object_is_never_replaced_with_unverified_bytes(self):
        store = Store()
        store.seed(key(ENTRIES[0]), b'artifact-X')
        before = store.versions[key(ENTRIES[0])][-1]
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, Source({ENTRIES[0]['url']: b'wrong-bytes!'}), entries=[ENTRIES[0]])
        self.assertEqual(caught.exception.failures, [('rejected', 'a')])
        self.assertEqual(store.versions[key(ENTRIES[0])][-1], before)
        self.assertEqual(store.puts, [])

    def test_an_unreadable_existing_object_is_ambiguous_and_not_overwritten(self):
        store = Store()
        store.seed(key(ENTRIES[0]), A)
        store.unreadable.add(key(ENTRIES[0]))
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, Source(BLOBS), entries=[ENTRIES[0]])
        self.assertEqual(caught.exception.failures, [('denied', 'a')])
        self.assertEqual(store.puts, [])


UNSIZED = dict(entry('u', b'unsized-artifact'), bytes=None)
UNSIZED_BLOBS = {UNSIZED['url']: b'unsized-artifact'}


class Source_failures(unittest.TestCase):
    def test_a_missing_source_is_unavailable_and_nothing_is_stored(self):
        store = Store()
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, Source({}), entries=[ENTRIES[0]])
        self.assertEqual(caught.exception.failures, [('unavailable', 'a')])
        self.assertEqual(store.versions, {})

    def test_a_transient_failure_is_retried_within_the_bound_then_succeeds(self):
        store, source, sleeps = Store(), Source(BLOBS), []
        source.script[ENTRIES[0]['url']] = [ac.TransientSource(), TimeoutError(), None]
        report = run(store, source, entries=[ENTRIES[0]], sleep=sleeps.append)
        self.assertEqual(report['fetched'], 1)
        self.assertEqual(len(source.calls), 3)
        self.assertEqual(sleeps, [2, 10])

    def test_retries_stop_at_the_bound(self):
        store, source = Store(), Source(BLOBS)
        source.script[ENTRIES[0]['url']] = [ac.TransientSource()] * 10
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, source, entries=[ENTRIES[0]])
        self.assertEqual(caught.exception.failures, [('unavailable', 'a')])
        self.assertEqual(len(source.calls), ac.FETCH_ATTEMPTS)
        self.assertEqual(store.versions, {})

    def test_a_connection_reset_and_an_incomplete_read_count_as_transient(self):
        source = Source(BLOBS)
        source.script[ENTRIES[0]['url']] = [ConnectionResetError(), http.client.IncompleteRead(b'x'), None]
        self.assertEqual(run(Store(), source, entries=[ENTRIES[0]])['fetched'], 1)

    def test_a_truncated_body_is_retried_but_a_complete_wrong_body_is_rejected_at_once(self):
        source = Source(BLOBS)
        source.script[ENTRIES[0]['url']] = [b'artifa', None]
        self.assertEqual(run(Store(), source, entries=[ENTRIES[0]])['fetched'], 1)
        source = Source(BLOBS)
        source.script[ENTRIES[0]['url']] = [b'artifact-X', None]     # right length, wrong digest
        store = Store()
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, source, entries=[ENTRIES[0]])
        self.assertEqual(caught.exception.failures, [('rejected', 'a')])
        self.assertEqual(len(source.calls), 1)
        self.assertEqual(store.versions, {})

    def test_a_pinned_size_mismatch_with_the_right_digest_is_rejected(self):
        wrong = dict(ENTRIES[0], bytes=len(A) + 1)
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(Store(), Source(BLOBS), entries=[wrong])
        self.assertEqual(caught.exception.failures, [('rejected', 'a')])

    def test_all_independent_failures_are_reported_together(self):
        source = Source({ENTRIES[1]['url']: B})
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(Store(), source)
        self.assertEqual(sorted(caught.exception.failures), [('unavailable', 'a'), ('unavailable', 'c')])
        self.assertEqual(caught.exception.report['fetched'], 1)

    def test_fetch_https_refuses_non_https_and_classifies_http_errors(self):
        import urllib.error
        from unittest import mock
        with self.assertRaises(ValueError):
            ac.fetch_https('http://x/a')
        for code, expected in ((404, ac.SourceUnavailable), (403, ac.SourceUnavailable), (429, ac.TransientSource), (503, ac.TransientSource)):
            with mock.patch('urllib.request.urlopen', side_effect=urllib.error.HTTPError('https://x', code, 'm', {}, None)):
                with self.assertRaises(expected):
                    ac.fetch_https('https://x/a')
        with mock.patch('urllib.request.urlopen', side_effect=urllib.error.URLError('reset')):
            with self.assertRaises(ac.TransientSource):
                ac.fetch_https('https://x/a')


class Concurrency_and_permissions(unittest.TestCase):
    def test_a_concurrent_writer_with_the_same_valid_bytes_is_reused_not_failed(self):
        store, source = Store(), Source(BLOBS)
        store.before_put = lambda s: s.seed(key(ENTRIES[0]), A)
        report = run(store, source, entries=[ENTRIES[0]])
        self.assertEqual((report['reused'], report['fetched']), (1, 0))
        self.assertEqual(len(store.versions[key(ENTRIES[0])]), 1)

    def test_a_concurrent_writer_with_bad_bytes_gets_one_conditional_repair(self):
        store, source = Store(), Source(BLOBS)
        store.before_put = lambda s: s.seed(key(ENTRIES[0]), b'artifact-X')
        report = run(store, source, entries=[ENTRIES[0]])
        self.assertEqual(report['repaired'], 1)
        self.assertEqual(store.puts[-1], (key(ENTRIES[0]), 'IfMatch'))
        self.assertEqual(store.versions[key(ENTRIES[0])][-1][1], A)

    def test_two_repairers_race_and_the_loser_reuses_the_winners_valid_object(self):
        store, source = Store(), Source(BLOBS)
        store.seed(key(ENTRIES[0]), b'artifact-X')
        store.before_put = lambda s: s.versions[key(ENTRIES[0])].append((s._etag(), A))
        report = run(store, source, entries=[ENTRIES[0]])
        self.assertEqual(report['reused'], 1)
        self.assertEqual(store.versions[key(ENTRIES[0])][-1][1], A)
        self.assertEqual(store.puts, [])

    def test_a_race_that_leaves_a_bad_object_after_a_repair_is_ambiguous(self):
        store, source = Store(), Source(BLOBS)
        store.seed(key(ENTRIES[0]), b'artifact-X')
        store.before_put = lambda s: s.versions[key(ENTRIES[0])].append((s._etag(), b'artifact-Y'))
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, source, entries=[ENTRIES[0]])
        self.assertEqual(caught.exception.failures, [('ambiguous', 'a')])

    def test_threads_populating_the_same_cache_end_with_one_valid_object_each(self):
        store, errors = Store(), []
        def worker():
            try:
                run(store, Source(BLOBS))
            except Exception as exc:    # a real race may raise nothing but must never raise a wrong-bytes outcome
                errors.append(exc)
        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads: t.start()
        for t in threads: t.join()
        self.assertEqual(errors, [])
        for item, data in zip(ENTRIES, (A, B, C)):
            self.assertEqual([d for _, d in store.versions[key(item)]], [data])

    def test_a_write_permission_error_is_denied_and_stops_the_run(self):
        store = Store()
        store.deny.add('put')
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, Source(BLOBS))
        self.assertEqual(caught.exception.failures, [('denied', 'a')])        # the rest are not tried
        self.assertEqual(store.versions, {})

    def test_a_listing_permission_error_stops_before_any_fetch(self):
        store, source = Store(), Source(BLOBS)
        store.deny.add('list')
        with self.assertRaises(Exception):
            run(store, source)
        self.assertEqual(source.calls, [])

    def test_delete_markers_and_incomplete_listings_are_ambiguous_before_any_fetch(self):
        for page in ({'Versions': [], 'IsTruncated': False, 'DeleteMarkers': [{'Key': 'k'}]},
                     {'Versions': [], 'IsTruncated': True},
                     {'Versions': [], 'IsTruncated': None}):
            store, source = Store(), Source(BLOBS)
            store.list_object_versions = lambda page=page, **kw: page
            with self.assertRaises(ac.ArtifactFailure) as caught:
                run(store, source)
            self.assertEqual(caught.exception.status, 'ambiguous')
            self.assertEqual(source.calls, [])

    def test_a_truncated_listing_is_followed_page_by_page(self):
        store = Store()
        for item, data in zip(ENTRIES, (A, B, C)):
            store.seed(key(item), data)
        full = store.list_object_versions(Prefix='environments/%s/cache/artifacts/' % ENV)['Versions']
        pages = [{'Versions': full[:2], 'IsTruncated': True, 'NextKeyMarker': 'k', 'NextVersionIdMarker': 'v'},
                 {'Versions': full[2:], 'IsTruncated': False}]
        seen = []
        store.list_object_versions = lambda **kw: (seen.append(kw.get('KeyMarker')), pages.pop(0))[1]
        self.assertEqual(run(store, Source({}))['reused'], 3)
        self.assertEqual(seen, [None, 'k'])

    def test_two_latest_versions_of_one_key_are_ambiguous(self):
        store = Store()
        store.seed(key(ENTRIES[0]), A)
        row = store.list_object_versions(Prefix='environments/')['Versions'][0]
        store.list_object_versions = lambda **kw: {'Versions': [row, dict(row)], 'IsTruncated': False}
        with self.assertRaises(ac.ArtifactFailure):
            run(store, Source(BLOBS))

    def test_messages_never_carry_urls_keys_buckets_or_store_text(self):
        store = Store()
        store.deny.add('put')
        item = entry('blob', b'x', url=SECRET_URL)
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(store, Source({SECRET_URL: b'x'}), entries=[item])
        text = str(caught.exception) + repr(caught.exception.failures) + repr(caught.exception.report)
        for forbidden in ('token-123', 'secret-bucket', 'secret-key', 'environments/', BUCKET, 'downloads.example'):
            self.assertNotIn(forbidden, text)
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            run(Store(), Source({}), entries=[item])
        self.assertNotIn('token-123', str(caught.exception))


class Populate_and_inspect(unittest.TestCase):
    def lock(self):
        return json.dumps({'charts': [{'chart': 'a', 'version': '1', 'sha256': sha(A), 'bytes': len(A), 'url': 'https://x/a'}],
                           'foundation_artifacts': []}).encode()

    def test_populate_on_an_empty_store_fetches_then_a_second_populate_downloads_nothing(self):
        store, source = Store(), Source({'https://x/a': A})
        first = ac.populate(store, BUCKET, ACCOUNT, KMS, ENV, self.lock(), fetch=source, sleep=lambda s: None)
        self.assertEqual((first['fetched'], first['stored']), (1, 1))
        second = ac.populate(store, BUCKET, ACCOUNT, KMS, ENV, self.lock(), fetch=Source({}), sleep=lambda s: None)
        self.assertEqual((second['fetched'], second['reused']), (0, 1))
        self.assertEqual(ac.verify(store, BUCKET, ACCOUNT, ENV, self.lock())['entries'], 1)

    def test_a_failed_acquisition_writes_no_manifest(self):
        store = Store()
        with self.assertRaises(ac.AcquisitionFailed):
            ac.populate(store, BUCKET, ACCOUNT, KMS, ENV, self.lock(), fetch=Source({}), sleep=lambda s: None)
        self.assertFalse(any('manifest' in k for k in store.versions))

    def test_verify_tolerates_a_superseded_version_but_reads_the_latest(self):
        store = Store()
        store.seed(key(entry('a', A)), b'artifact-X')
        ac.populate(store, BUCKET, ACCOUNT, KMS, ENV, self.lock(), fetch=Source({'https://x/a': A}), sleep=lambda s: None)
        self.assertEqual(ac.verify(store, BUCKET, ACCOUNT, ENV, self.lock())['entries'], 1)

    def test_inspect_accepts_an_empty_cache_and_counts_what_is_missing(self):
        report = ac.inspect(Store(), BUCKET, ACCOUNT, ENV, self.lock())
        self.assertEqual((report['present'], report['missing'], report['unaccounted']), (0, 1, []))

    def test_inspect_with_the_reference_profile_counts_the_reference_extras(self):
        plain = ac.inspect(Store(), BUCKET, ACCOUNT, ENV, self.lock())
        reference = ac.inspect(Store(), BUCKET, ACCOUNT, ENV, self.lock(), reference=True)
        self.assertEqual(reference['missing'] - plain['missing'], len(ac.reference_extra_entries()))

    def test_inspect_refuses_an_ambiguous_cache(self):
        store = Store()
        store.list_object_versions = lambda **kw: {'Versions': [], 'IsTruncated': True}
        with self.assertRaises(ac.ArtifactFailure):
            ac.inspect(store, BUCKET, ACCOUNT, ENV, self.lock())


if __name__ == '__main__':
    unittest.main()

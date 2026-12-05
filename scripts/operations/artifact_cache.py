"""Immutable, content-addressed artifact cache in the environment's protected store.

Entries come from the pinned lock, never from a live source: each is a URL-fetched blob with a locked SHA-256.
Objects live at environments/<env>/cache/artifacts/<sha256> and are written once (If-None-Match, SSE-KMS).
The manifest is written last, so its presence means every listed object was stored and read back.
Bytes are verified again when consumed. Entries this cache does not hold are named in `uncovered`; a caller
must not treat the cache as complete while that list is non-empty.
"""
import concurrent.futures
import chain_store_aws_cli
import hashlib
import http.client
import json
import re
import shlex
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

SHA = re.compile(r'[0-9a-f]{64}\Z')
MAX_BYTES = 4096 * 1024 * 1024  # the RKE2 images archive is the largest locked artifact
RKE2_RELEASE_FILES = ('rke2/rke2.linux-amd64.tar.gz', 'rke2/rke2-images.linux-amd64.tar.zst')
UNCOVERED = ('os_packages',)  # reported only when the caller supplies no OS package inputs


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def lock_digest(lock_bytes):
    """Identity of the artifact entries in the lock, not of the whole file, so an unrelated edit (a pinned source
    hash, say) neither invalidates a populated cache nor forces it to be rebuilt."""
    # Strict accounting happens where entries are used; the OS inputs are bound separately by manifest_id.
    entries, git = expected_entries(json.loads(lock_bytes), strict=False)
    return hashlib.sha256(_canonical({'entries': entries, 'git': git})).hexdigest()


def os_input_bytes(root):
    """The OS lock and the package URI log the lock binds by hash, read from the kit checkout."""
    root = Path(root)
    return ((root / 'terraform/os-package-lock.json').read_bytes(), (root / 'terraform/os-package-uri-log.txt').read_bytes())


def os_entries(os_lock_bytes, uri_log_bytes):
    """OS package blobs: digests and sizes from the OS lock, locations from the URI log that the lock binds by hash."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
    from collect_os_packages import reviewed_locator
    os_lock = json.loads(os_lock_bytes)
    if hashlib.sha256(uri_log_bytes).hexdigest() != os_lock['commands'][1]['sha256']:
        raise ValueError('The package URI log differs from the one the OS lock binds')
    uris = {}
    for line in uri_log_bytes.decode().splitlines():
        if line.startswith("'https://"):
            fields = shlex.split(line)
            if fields[1] in uris:
                raise ValueError('Duplicate package URI')
            uris[fields[1]] = (fields[0], int(fields[2]))
    entries = []
    for package in os_lock['packages']:
        url, size = uris[package['filename']]
        parsed = urlparse(url)
        if (not reviewed_locator(parsed) or parsed.query or parsed.fragment or size != package['bytes'] or
                not SHA.fullmatch(package['sha256'])):
            raise ValueError('Unreviewed package locator or size: ' + package['package'])
        entries.append({'kind': 'os_package', 'name': package['package'] + '-' + package['version'],
                        'sha256': package['sha256'], 'bytes': package['bytes'], 'url': url})
    if len(uris) != len(entries):
        raise ValueError('URI log and OS lock membership differ')
    return entries


def supplemental_chart_rows(lock):
    """Return the eSignet chart rows when this is the current base chart lock.

    eSignet is held in a small, separately reviewed lock because the upstream
    lock keeps it disabled. Those charts still need the same protected cache
    as the base charts when a selection enables the capability.
    """
    root = Path(__file__).resolve().parents[2]
    base = json.loads((root / 'upstream-lock.json').read_bytes())
    if lock.get('charts') != base.get('charts'):
        return []
    raw = (root / 'upstream-lock.json').read_bytes()
    supplement = json.loads((root / 'terraform/esignet-lock.json').read_bytes())
    if supplement.get('baseline_lock_sha256') != hashlib.sha256(raw).hexdigest():
        raise ValueError('The eSignet chart lock is bound to a different base lock')
    charts = supplement.get('charts')
    if not isinstance(charts, list):
        raise ValueError('The eSignet chart lock is invalid')
    return charts


def expected_entries(lock, os_inputs=None, strict=False):
    """Every locked blob this cache must hold, sorted, plus the lock entries served by the locked Git source."""
    blobs, git = {}, []
    charts = list(lock['charts']) + supplemental_chart_rows(lock)
    for chart in charts:
        if chart.get('url'):
            blobs.setdefault(chart['sha256'], {'kind': 'chart', 'name': chart.get('release', chart['chart']) + '-' + str(chart.get('version')),
                                                'sha256': chart['sha256'], 'bytes': chart.get('bytes'), 'url': chart['url']})
        else:
            git.append(chart.get('release', chart['chart']))
    for item in lock['foundation_artifacts']:
        if item.get('url') and not (item.get('type') == 'tool' and item.get('platform') != 'linux-amd64'):
            blobs.setdefault(item['sha256'], {'kind': item['type'], 'name': item['name'] + '-' + str(item.get('platform') or ''),
                                              'sha256': item['sha256'], 'bytes': item.get('bytes'), 'url': item['url']})
    if os_inputs:
        for entry in os_entries(*os_inputs):
            blobs.setdefault(entry['sha256'], entry)
    # The hosts stage consumes artifacts the lock records only by digest. Each is either already a locked blob above,
    # or its location is derived from the locked RKE2 release and the digest still verifies every byte. Anything
    # else is reported by `unaccounted` and does not stop the run, so new artifacts are easy to add to the lock.
    release = next((a['url'] for a in lock['foundation_artifacts'] if a.get('name') == 'rke2' and a.get('type') == 'release_manifest'), None)
    for name, digest in sorted((lock.get('foundation_test', {}).get('artifact_hashes') or {}).items()):
        if digest in blobs:
            continue
        if name in RKE2_RELEASE_FILES and release:
            blobs[digest] = {'kind': 'rke2_release', 'name': name, 'sha256': digest, 'bytes': None,
                             'url': release.rsplit('/', 1)[0] + '/' + name.rsplit('/', 1)[-1]}
        elif strict:
            raise ValueError('A locked artifact has no cache entry: ' + name)
    for entry in blobs.values():
        if not SHA.fullmatch(entry['sha256']) or not entry['url'].startswith('https://'):
            raise ValueError('Invalid locked artifact entry')
    return sorted(blobs.values(), key=lambda e: e['sha256']), sorted(git)


def unaccounted(lock, os_inputs=None):
    """Names the lock lists by digest that this cache neither holds nor can locate; reported, never fatal."""
    entries, _ = expected_entries(lock, os_inputs)
    held = {e['sha256'] for e in entries}
    return sorted(name for name, digest in (lock.get('foundation_test', {}).get('artifact_hashes') or {}).items()
                  if digest not in held)


def object_key(environment, sha256):
    if not SHA.fullmatch(sha256):
        raise ValueError('Invalid digest')
    return 'environments/%s/cache/artifacts/%s' % (environment, sha256)


def manifest_id(manifest):
    """Identity of a manifest: the lock plus the OS inputs it was built from, so a changed input never collides."""
    return hashlib.sha256((manifest['lock_sha256'] + ':' + (manifest.get('os_inputs_sha256') or '')).encode()).hexdigest()


def manifest_key(environment, digest):
    return 'environments/%s/cache/artifacts-manifest/%s.json' % (environment, digest)


def build_manifest(environment, lock_bytes, lock, os_inputs=None):
    entries, git = expected_entries(lock, os_inputs)
    return {'schema': 1, 'environment': environment, 'lock_sha256': lock_digest(lock_bytes),
            'entries': [{'kind': e['kind'], 'name': e['name'], 'sha256': e['sha256'],
                         'key': object_key(environment, e['sha256'])} for e in entries],
            'git_locked': git,
            'uncovered': [] if os_inputs else list(UNCOVERED),
            'os_inputs_sha256': hashlib.sha256(b''.join(os_inputs)).hexdigest() if os_inputs else None}


FETCH_ATTEMPTS = 3            # per artifact, including the first
FETCH_BACKOFF = (2, 10)       # seconds before the second and third attempts
FETCH_TIMEOUT = 300           # seconds per socket operation
INDEX_PAGES = 50              # bounds the listing loop
VERIFY_WORKERS = 8            # concurrent cache reads while verifying; each read is streamed, so memory stays bounded
CHUNK = 1024 * 1024
DENIED_CODES = {'AccessDenied', '403', 'AllAccessDisabled'}


class SourceUnavailable(Exception):
    """The locked source gave a definite refusal (not found, forbidden, gone): retrying cannot help."""


class TransientSource(Exception):
    """The locked source failed in a way that may pass: timeout, connection loss, truncation, 429 or 5xx."""


class ArtifactFailure(Exception):
    """One artifact failed closed. `status` is unavailable, rejected, denied or ambiguous; `name` is the public pinned name.

    Messages never carry URLs, keys, bucket names or response bodies."""
    def __init__(self, status, name):
        super().__init__(status + ': ' + name)
        self.status, self.name = status, name


class AcquisitionFailed(ValueError):
    """Some artifacts could not be obtained. `failures` is a list of (status, name); `report` is the partial result."""
    def __init__(self, failures, report):
        super().__init__('Artifacts not obtained: ' + ', '.join('%s %s' % pair for pair in failures[:20]) +
                         (' (+%d more)' % (len(failures) - 20) if len(failures) > 20 else ''))
        self.failures, self.report = failures, report


def fetch_https(url, *, timeout=FETCH_TIMEOUT):
    """One bounded HTTPS read. Raises SourceUnavailable for a definite refusal and TransientSource for a retryable failure."""
    if not url.startswith('https://'):
        raise ValueError('Only HTTPS artifact sources are accepted')
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            data = response.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code in (408, 425, 429) or exc.code >= 500:
            raise TransientSource() from None
        raise SourceUnavailable() from None
    except (urllib.error.URLError, OSError, http.client.HTTPException):
        raise TransientSource() from None
    if len(data) > MAX_BYTES:
        raise ValueError('Artifact exceeds the size limit')
    return data


def fetch_verified(entry, fetch=fetch_https, *, attempts=FETCH_ATTEMPTS, sleep=time.sleep, backoff=FETCH_BACKOFF):
    """Bytes from the locked source that match the locked digest and size, or an ArtifactFailure.

    A transient failure or a truncated body is retried within the bound. A complete body with another digest is rejected
    at once (a pinned source that changed is not transient), and a refusal is never retried. No other source is tried."""
    name, expected = entry['name'], entry.get('bytes')
    for attempt in range(attempts):
        try:
            data = fetch(entry['url'])
        except SourceUnavailable:
            raise ArtifactFailure('unavailable', name) from None
        except (TransientSource, OSError, http.client.HTTPException):
            data = None
        if data is not None:
            digest_ok = hashlib.sha256(data).hexdigest() == entry['sha256']
            size_ok = not isinstance(expected, int) or len(data) == expected
            if digest_ok and size_ok:
                return data
            if digest_ok or not (isinstance(expected, int) and len(data) < expected):
                raise ArtifactFailure('rejected', name)       # not truncated: the pinned source disagrees with the lock
        if attempt + 1 < attempts:
            sleep(backoff[min(attempt, len(backoff) - 1)])
    raise ArtifactFailure('unavailable', name)


def _conflict(exc):
    return chain_store_aws_cli.error_code(exc) in {'PreconditionFailed', 'ConditionalRequestConflict', '412', '409'}


def _put(client, args, key, body, kms, *, if_match=None):
    """Write once (If-None-Match) or, to replace a known-bad object, only over exactly that version (If-Match).
    Returns False when another writer got there first."""
    condition = {'IfMatch': if_match} if if_match else {'IfNoneMatch': '*'}
    try:
        client.put_object(**args, Key=key, Body=body, ContentType='application/octet-stream', **condition,
                          ServerSideEncryption='aws:kms', SSEKMSKeyId=kms)
    except Exception as exc:
        if not _conflict(exc):
            raise
        return False
    return True


def _read(client, args, key):
    return _read_tagged(client, args, key)[0]


def _read_tagged(client, args, key):
    response = client.get_object(**args, Key=key)
    stream = response['Body']
    try:
        return stream.read(MAX_BYTES + 1), response.get('ETag')
    finally:
        if hasattr(stream, 'close'):
            stream.close()


def _digest_tagged(client, args, key):
    """Hash the latest version of an object as it streams: (sha256 hex, length, ETag of the object that was read).

    The ETag comes from the same read that was hashed, so it names exactly the bytes whose digest this is; a later conditional
    write over that ETag fails if the object was replaced in between. The object is never held in memory."""
    response = client.get_object(**args, Key=key)
    stream, digest, length = response['Body'], hashlib.sha256(), 0
    try:
        while True:
            block = stream.read(CHUNK)
            if not block:
                break
            length += len(block)
            if length > MAX_BYTES:
                raise ValueError('Artifact exceeds the size limit')
            digest.update(block)
    finally:
        if hasattr(stream, 'close'):
            stream.close()
    return digest.hexdigest(), length, response.get('ETag')


def _index(client, args, environment):
    """The latest version of every cached object, from complete listing pages. Returns (rows by key, superseded count).

    Fails closed on an incomplete listing or a delete marker. Superseded versions (left when a corrupt object was replaced)
    are counted and never read: every read targets the latest version and re-verifies its digest."""
    rows, superseded, marker = {}, 0, {}
    for _ in range(INDEX_PAGES):
        page = client.list_object_versions(**args, Prefix='environments/%s/cache/artifacts/' % environment, **marker)
        if page.get('DeleteMarkers'):
            raise ArtifactFailure('ambiguous', 'cache listing')
        for row in page.get('Versions', []):
            if not row.get('IsLatest'):
                superseded += 1
            elif row['Key'] in rows:
                raise ArtifactFailure('ambiguous', 'cache listing')
            else:
                rows[row['Key']] = row
        truncated = page.get('IsTruncated')
        if truncated is False:
            return rows, superseded
        key_marker, version_marker = page.get('NextKeyMarker'), page.get('NextVersionIdMarker')
        if truncated is not True or not isinstance(key_marker, str) or not key_marker or not isinstance(version_marker, str) or not version_marker:
            raise ArtifactFailure('ambiguous', 'cache listing')
        marker = {'KeyMarker': key_marker, 'VersionIdMarker': version_marker}
    raise ArtifactFailure('ambiguous', 'cache listing')


def _guarded(name, call):
    """Run a store call; a permission error is `denied`, anything else is `ambiguous`. Never forwards the store's message."""
    try:
        return call()
    except ArtifactFailure:
        raise
    except Exception as exc:
        raise ArtifactFailure('denied' if getattr(exc, 'code', None) in DENIED_CODES else 'ambiguous', name) from None


def _intact(entry, data):
    expected = entry.get('bytes')
    return hashlib.sha256(data).hexdigest() == entry['sha256'] and (not isinstance(expected, int) or len(data) == expected)


def _write_verified(client, args, key, data, kms, entry, *, if_match=None):
    """Write the verified bytes and read them back. Returns True when written, False when another writer won."""
    name = entry['name']
    if not _guarded(name, lambda: _put(client, args, key, data, kms, if_match=if_match)):
        return False
    if not _intact(entry, _guarded(name, lambda: _read(client, args, key))):
        raise ArtifactFailure('ambiguous', name)
    return True


def check_cached(client, args, environment, entry, row):
    """Is the cached object the pinned artifact? Returns (state, etag, hashed): state is 'absent', 'valid' or 'corrupt'.

    A cached object is judged by its content: it is streamed and its SHA-256 and length must match the lock. Size, ETag and name
    are never accepted as proof of content. The one shortcut is negative: a listed size that differs from a pinned size proves
    the object wrong without a read. `etag` names the exact object that was judged, for a conditional repair."""
    if row is None:
        return 'absent', None, False
    name, key, expected = entry['name'], object_key(environment, entry['sha256']), entry.get('bytes')
    if isinstance(expected, int) and isinstance(row.get('Size'), int) and row['Size'] != expected:
        return 'corrupt', row.get('ETag'), False
    digest, length, etag = _guarded(name, lambda: _digest_tagged(client, args, key))
    if digest == entry['sha256'] and (not isinstance(expected, int) or length == expected):
        return 'valid', etag, True
    return 'corrupt', etag, True


def acquire(client, args, kms, environment, entry, row, *, fetch=fetch_https, attempts=FETCH_ATTEMPTS, sleep=time.sleep,
            backoff=FETCH_BACKOFF, verdict=None):
    """One artifact, cache first. Returns 'reused', 'fetched' or 'repaired'; raises ArtifactFailure otherwise.

    `row` is the object's latest listing row, or None when the cache has no object under its digest key. `verdict` is a
    `check_cached` result already obtained (the batch path verifies in parallel first); otherwise it is computed here.
    1. A cached object is used only after its content matches the locked digest and size.
    2. An absent one is fetched from the locked source, verified, then stored write-once.
    3. A corrupt one is replaced only with verified pinned bytes and only while its ETag is still the one that was judged
       corrupt (If-Match), so a valid object is never overwritten and a concurrent replacement is detected.
    A cache object that cannot be read, a permission error, or a lost race that leaves no valid object is ambiguous or
    denied: nothing is overwritten and nothing falls back to another source or version."""
    name, key = entry['name'], object_key(environment, entry['sha256'])
    state, etag, _ = verdict if verdict is not None else check_cached(client, args, environment, entry, row)
    if state == 'valid':
        return 'reused'
    stale = None
    if state == 'corrupt':
        if not isinstance(etag, str) or not etag:
            raise ArtifactFailure('ambiguous', name)     # a bad object whose version cannot be named is not replaced
        stale = etag
    data = fetch_verified(entry, fetch, attempts=attempts, sleep=sleep, backoff=backoff)
    if _write_verified(client, args, key, data, kms, entry, if_match=stale):
        return 'repaired' if stale else 'fetched'
    # Another writer got there first. Use its object only if it is valid; a bad one gets one conditional repair.
    current, current_etag = _guarded(name, lambda: _read_tagged(client, args, key))
    if _intact(entry, current):
        return 'reused'
    if stale is not None or not isinstance(current_etag, str) or not current_etag:
        raise ArtifactFailure('ambiguous', name)
    if _write_verified(client, args, key, data, kms, entry, if_match=current_etag):
        return 'repaired'
    raise ArtifactFailure('ambiguous', name)


def acquire_entries(client, bucket, account, kms, environment, entries, *, fetch=fetch_https, attempts=FETCH_ATTEMPTS,
                    sleep=time.sleep, backoff=FETCH_BACKOFF, clock=time.monotonic, workers=VERIFY_WORKERS):
    """Make every entry present and content-valid in the cache. Returns a report; raises AcquisitionFailed otherwise.

    Phase 1 judges every cached object by content, `workers` at a time (each read streamed). A permission error or an
    unreadable cache stops the run before anything is fetched or written. Phase 2 fetches the absent objects and repairs the
    corrupt ones one at a time. Independent failures (unavailable, rejected) are all collected so one run names every problem;
    a permission or ambiguous-state failure in phase 2 stops at once."""
    args = {'Bucket': bucket, 'ExpectedBucketOwner': account}
    rows, superseded = _index(client, args, environment)
    unique = list({e['sha256']: e for e in entries}.values())          # one object per digest, one download per object
    report = {'reused': 0, 'fetched': 0, 'repaired': 0, 'superseded': superseded, 'fetched_names': [], 'repaired_names': [],
              'seconds': {'reused': 0.0, 'fetched': 0.0, 'repaired': 0.0, 'failed': 0.0}, 'workers': workers}
    started, timings, failures = clock(), [], []

    def judge(entry):
        began = clock()
        try:
            return check_cached(client, args, environment, entry, rows.get(object_key(environment, entry['sha256']))), clock() - began, None
        except ArtifactFailure as failure:
            return None, clock() - began, failure

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(workers))) as pool:
        judged = list(pool.map(judge, unique))
    blocking = [failure for _, _, failure in judged if failure is not None]
    report['verify_seconds'] = round(clock() - started, 1)
    report['objects_hashed'] = sum(1 for verdict, _, _ in judged if verdict and verdict[2])
    if blocking:
        report.update(failed=len(blocking), seconds={k: round(v, 1) for k, v in report['seconds'].items()}, elapsed_seconds=report['verify_seconds'], slowest=[])
        raise AcquisitionFailed([(f.status, f.name) for f in blocking], report)
    for (verdict, spent, _failure), entry in zip(judged, unique):
        timings.append((spent, entry['name']))
        began = clock()
        try:
            status = acquire(client, args, kms, environment, entry, rows.get(object_key(environment, entry['sha256'])),
                             fetch=fetch, attempts=attempts, sleep=sleep, backoff=backoff, verdict=verdict)
        except ArtifactFailure as failure:
            report['seconds']['failed'] += clock() - began
            failures.append((failure.status, failure.name))
            if failure.status in ('denied', 'ambiguous'):
                break
            continue
        spent_now = clock() - began
        report[status] += 1
        report['seconds'][status] += spent_now + (spent if status == 'reused' else 0)
        if status != 'reused':
            report[status + '_names'].append(entry['name'])
    report['failed'] = len(failures)
    # Evidence for sizing the step: where the time went, with public artifact names only.
    report['seconds'] = {key: round(value, 1) for key, value in report['seconds'].items()}
    report['elapsed_seconds'] = round(clock() - started, 1)
    report['slowest'] = [[name, round(spent, 1)] for spent, name in sorted(timings, reverse=True)[:5]]
    if failures:
        raise AcquisitionFailed(failures, report)
    return report


def populate(client, bucket, account, kms, environment, lock_bytes, *, fetch=fetch_https, os_inputs=None, **bounds):
    """Make every locked blob present and valid (cache first), then write the manifest. Re-runs are safe and download
    nothing that is already cached and intact."""
    lock = json.loads(lock_bytes)
    manifest = build_manifest(environment, lock_bytes, lock, os_inputs)
    args = {'Bucket': bucket, 'ExpectedBucketOwner': account}
    report = acquire_entries(client, bucket, account, kms, environment, expected_entries(lock, os_inputs)[0], fetch=fetch, **bounds)
    body = _canonical(manifest)
    if not _put(client, args, manifest_key(environment, manifest_id(manifest)), body, kms):
        if _read(client, args, manifest_key(environment, manifest_id(manifest))) != body:
            raise ValueError('An existing manifest differs from this lock')
    return {'stored': report['fetched'] + report['repaired'], 'reused': report['reused'], 'entries': len(manifest['entries']),
            'fetched': report['fetched'], 'repaired': report['repaired'], 'superseded': report['superseded'],
            'fetched_names': report['fetched_names'][:50], 'repaired_names': report['repaired_names'][:50],
            'seconds': report['seconds'], 'elapsed_seconds': report['elapsed_seconds'], 'slowest': report['slowest'],
            'verify_seconds': report['verify_seconds'], 'objects_hashed': report['objects_hashed'], 'workers': report['workers']}


def verify(client, bucket, account, environment, lock_bytes, os_inputs=None):
    """Read-only: the manifest for this exact lock exists and matches, and one complete listing shows every object.
    Returns the uncovered list so callers can refuse an incomplete cache."""
    lock = json.loads(lock_bytes)
    expected = build_manifest(environment, lock_bytes, lock, os_inputs)
    args = {'Bucket': bucket, 'ExpectedBucketOwner': account}
    if _read(client, args, manifest_key(environment, manifest_id(expected))) != _canonical(expected):
        raise ValueError('Artifact manifest differs from the current lock')
    try:
        rows, _ = _index(client, args, environment)
    except ArtifactFailure:
        raise ValueError('Artifact listing is incomplete or ambiguous') from None
    sizes = {key: row.get('Size') for key, row in rows.items()}
    sized = {e['sha256']: e.get('bytes') for e in expected_entries(lock, os_inputs)[0]}
    for entry in expected['entries']:
        if entry['key'] not in sizes or (isinstance(sized[entry['sha256']], int) and sizes[entry['key']] != sized[entry['sha256']]):
            raise ValueError('A locked artifact is missing or differs in size')
    # Reported at read time and never stored, so a stored manifest stays valid when the lock gains new artifacts.
    return {'entries': len(expected['entries']), 'uncovered': expected['uncovered'],
            'unaccounted': unaccounted(lock, os_inputs)}


def inspect(client, bucket, account, environment, lock_bytes, os_inputs=None, *, reference=False, root=None):
    """Read-only state of the cache for a fresh start. An empty or partial cache is fine: the prepare step fills it.

    Returns counts plus what a prepare step cannot fix: `uncovered` (entries this cache cannot hold) and `unaccounted`
    (locked artifacts with no pinned source). An ambiguous cache (incomplete listing, delete markers, duplicate latest
    versions) raises ArtifactFailure."""
    lock = json.loads(lock_bytes)
    manifest = build_manifest(environment, lock_bytes, lock, os_inputs)
    entries = list(expected_entries(lock, os_inputs)[0])
    if reference:
        entries += reference_extra_entries(root)
    args = {'Bucket': bucket, 'ExpectedBucketOwner': account}
    rows, superseded = _index(client, args, environment)
    present = missing = wrong_size = 0
    for entry in {e['sha256']: e for e in entries}.values():
        row = rows.get(object_key(environment, entry['sha256']))
        if row is None:
            missing += 1
        elif isinstance(entry.get('bytes'), int) and row.get('Size') != entry['bytes']:
            wrong_size += 1
        else:
            present += 1
    return {'present': present, 'missing': missing, 'wrong_size': wrong_size, 'superseded': superseded,
            'uncovered': manifest['uncovered'], 'unaccounted': unaccounted(lock, os_inputs)}


def materialize_charts(client, bucket, account, environment, lock, destination, *, chart_names=None):
    """Copy every cached chart blob to `<destination>/<cache_filename>`, re-verifying each digest as it is consumed.

    Charts taken from the upstream infra repository come from `terraform/upstream/charts` in this repository."""
    from pathlib import Path
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    args = {'Bucket': bucket, 'ExpectedBucketOwner': account}
    written = 0
    repo_charts = Path(__file__).resolve().parents[2] / 'terraform/upstream/charts'
    charts = list(lock['charts'])
    if chart_names is not None:
        names = set(chart_names)
        charts = [chart for chart in charts if chart.get('chart') in names]
        if not names or len(charts) != len(names) or {chart.get('chart') for chart in charts} != names:
            raise ValueError('Required chart selection is missing or ambiguous')
    else:
        charts += supplemental_chart_rows(lock)
    for chart in charts:
        if chart.get('cache_filename') != chart['sha256'] + '.tgz':
            raise ValueError('Unexpected chart cache filename')
        if not chart.get('url'):
            # Charts the lock takes from the upstream infra repository at a locked revision are tiny and are kept in
            # the Kit repository itself, still checked against their locked digest when used.
            data = (repo_charts / chart['cache_filename']).read_bytes()
        else:
            try:
                data = _read(client, args, object_key(environment, chart['sha256']))
            except Exception as exc:
                raise ValueError('The artifact cache lacks chart ' + str(chart.get('chart')) + '; the chain prepares the cache before it creates capacity') from exc
        if hashlib.sha256(data).hexdigest() != chart['sha256']:
            raise ValueError('Cached chart differs from its locked digest: ' + chart['chart'])
        target = destination / chart['cache_filename']
        if not target.exists():
            target.write_bytes(data)
            target.chmod(0o600)
            written += 1
    # Charts derived rather than listed in the lock (the Istio operator chart) are kept in the repository, named by
    # their digest and checked against it.
    for path in sorted(repo_charts.glob('*.tgz')) if chart_names is None else ():
        target = destination / path.name
        if target.exists():
            continue
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() + '.tgz' != path.name:
            raise ValueError('A repository chart differs from its digest name: ' + path.name)
        target.write_bytes(data)
        target.chmod(0o600)
        written += 1
    return written


def materialize_foundation_charts(client, bucket, account, environment, lock, destination):
    """Copy the chart packages the lock lists among its foundation artifacts (the NFS CSI chart) to `<destination>/<cache_filename>`.

    They are cached under their digest like every other blob, but they are not rows of `lock['charts']`, so `materialize_charts`
    never places them; the reference reviews read the storage chart from the same directory. Each digest is re-verified as consumed."""
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    args = {'Bucket': bucket, 'ExpectedBucketOwner': account}
    written = 0
    for row in lock['foundation_artifacts']:
        if row.get('type') != 'chart':
            continue
        if row.get('cache_filename') != row['sha256'] + '.tgz' or not row.get('url'):
            raise ValueError('Unexpected foundation chart cache entry')
        try:
            data = _read(client, args, object_key(environment, row['sha256']))
        except Exception as exc:
            raise ValueError('The artifact cache lacks ' + str(row.get('name')) + '; the chain prepares the cache before it creates capacity') from exc
        if hashlib.sha256(data).hexdigest() != row['sha256']:
            raise ValueError('Cached foundation chart differs from its locked digest: ' + str(row.get('name')))
        target = destination / row['cache_filename']
        if not target.exists():
            target.write_bytes(data)
            target.chmod(0o600)
            written += 1
    # The reviews name the storage chart from `foundation_test.artifact_hashes['csi.tgz']`: it must be one of the files placed.
    storage = (lock.get('foundation_test') or {}).get('artifact_hashes', {}).get('csi.tgz')
    if storage is not None and not (destination / (storage + '.tgz')).is_file():
        raise ValueError('The storage chart named by the lock is not a locked foundation chart')
    return written


# -- artifacts only the reference profile consumes ---------------------------------------------------------------------
# The Rancher bootstrap wheels and the observation charts are pinned in their own record files, not in the upstream lock,
# so the lock-based manifest above does not cover them. They are kept in the same content-addressed store under their own
# functions, so adding them never changes the lock manifest a selection environment already verified.
REFERENCE_RECORDS = ('terraform/upstream/observation-artifacts.json', 'terraform/upstream/rancher-http-artifacts.json')
# The pinned kubectl every reference stage review binds as tools/kubectl. Its record is the one `reference_template.kubectl_tool` reads, so
# there is one pin: the cache holds exactly the bytes that record names, under the same digest.
KUBECTL_RECORD = 'terraform/upstream/kubectl-tool.json'


def reference_extra_entries(root=None):
    """Every reference-only blob: {'sha256', 'name', 'url', 'bytes', 'filename'}, sorted by digest, from the pinned records.

    The records are the observation charts, the Rancher bootstrap wheels and the pinned kubectl. Every entry must pin its size, so a
    truncated or padded download is never accepted on digest alone."""
    root = Path(root) if root else Path(__file__).resolve().parents[2]
    observation = json.loads((root / REFERENCE_RECORDS[0]).read_bytes())
    http = json.loads((root / REFERENCE_RECORDS[1]).read_bytes())
    found = {}
    for chart in observation['charts']:
        found[chart['sha256']] = {'sha256': chart['sha256'], 'name': chart['name'] + '-' + str(chart['version']),
                                  'url': chart['url'], 'bytes': chart.get('bytes'), 'filename': chart['sha256'] + '.tgz'}
    for wheel in http['wheels']:
        found[wheel['sha256']] = {'sha256': wheel['sha256'], 'name': wheel['name'] + '-' + str(wheel['version']),
                                  'url': wheel['url'], 'bytes': wheel.get('bytes'), 'filename': wheel['sha256'] + '.whl'}
    kubectl = json.loads((root / KUBECTL_RECORD).read_bytes())
    found[kubectl['sha256']] = {'sha256': kubectl['sha256'], 'name': kubectl['name'] + '-' + str(kubectl['version']),
                                'url': kubectl['url'], 'bytes': kubectl.get('bytes'), 'filename': kubectl['sha256'] + '.bin'}
    for entry in found.values():
        if not SHA.fullmatch(entry['sha256']) or not entry['url'].startswith('https://') or not isinstance(entry['bytes'], int):
            raise ValueError('Invalid reference artifact entry')
    return sorted(found.values(), key=lambda e: e['sha256'])


def populate_reference_extras(client, bucket, account, kms, environment, *, fetch=fetch_https, root=None, **bounds):
    """Make every reference-only blob present and valid in the cache (cache first, same rules as `populate`)."""
    entries = reference_extra_entries(root)
    report = acquire_entries(client, bucket, account, kms, environment, entries, fetch=fetch, **bounds)
    return {'reference_stored': report['fetched'] + report['repaired'], 'reference_reused': report['reused'],
            'reference_entries': len(entries), 'reference_fetched': report['fetched'], 'reference_repaired': report['repaired'],
            'reference_elapsed_seconds': report['elapsed_seconds'], 'reference_objects_hashed': report['objects_hashed']}


def materialize_reference_extras(client, bucket, account, environment, destination, *, root=None):
    """Write every reference-only blob to `<destination>/<sha256>.tgz|.whl|.bin`, re-verifying each digest as it is consumed.

    A missing blob is an error naming the artifact, never a download: the cache is populated by its own workflow."""
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    args = {'Bucket': bucket, 'ExpectedBucketOwner': account}
    written = 0
    for entry in reference_extra_entries(root):
        try:
            data = _read(client, args, object_key(environment, entry['sha256']))
        except Exception as exc:
            raise ValueError('The reference artifact cache lacks ' + entry['name'] + '; the chain prepares the cache before it creates capacity, or run the artifact cache workflow') from exc
        if hashlib.sha256(data).hexdigest() != entry['sha256']:
            raise ValueError('Cached reference artifact differs from its pinned digest: ' + entry['name'])
        target = destination / entry['filename']
        if not target.exists():
            target.write_bytes(data)
            target.chmod(0o600)
            written += 1
    return written

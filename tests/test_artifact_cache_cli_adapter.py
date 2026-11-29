"""Cache-first acquisition through the real `ChainStoreAwsCli` adapter, with an emulated `aws s3api`.

The emulator parses the exact commands the adapter builds and answers like S3 does for the operations the cache uses:
quoted ETags, If-None-Match and If-Match conditions on put-object (a mismatch is `PreconditionFailed`, a concurrent conflicting
write is `ConditionalRequestConflict`, a missing object under If-Match is `NoSuchKey`), `AccessDenied` for a missing key because the
role has no s3:ListBucket, and a raw version listing. It proves the adapter, the commands and the error mapping; it does not
prove the deployed bucket policy or the runner's AWS CLI, which stay marked unproven until the live self-test."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache as ac
import chain_store_aws_cli as cli

ENV, BUCKET, ACCOUNT = 'e1', 'bucket', '123456789012'
KMS = 'arn:aws:kms:ap-south-1:123456789012:key/k'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Aws:
    """Stands in for subprocess.run of the AWS CLI."""
    def __init__(self):
        self.history = {}        # key -> [(etag, body)]
        self.commands = []
        self.counter = 0
        self.hook = None         # called once before the next put-object, to model another writer
        self.fail_put_with = None
        self.deny_put = False

    def etag(self):
        self.counter += 1
        return '"%032x"' % self.counter

    def seed(self, key, body):
        self.history.setdefault(key, []).append((self.etag(), body))

    def __call__(self, command, input=None, capture_output=True, check=False, timeout=None):
        self.commands.append(list(command))
        args = command[command.index('s3api') + 1:]
        operation = args[0]
        option = lambda name: args[args.index(name) + 1] if name in args else None
        key = option('--key')
        if operation == 'list-object-versions':
            rows = [{'Key': k, 'ETag': h[-1 - i][0] if False else v[0], 'Size': len(v[1]), 'IsLatest': i == len(h) - 1, 'VersionId': 'v%d' % i}
                    for k, h in sorted(self.history.items()) if k.startswith(option('--prefix')) for i, v in enumerate(h)]
            return self.ok({'Versions': rows, 'IsTruncated': False})
        if operation == 'get-object':
            if key not in self.history:
                return self.error('AccessDenied', 'GetObject')        # no s3:ListBucket: a missing key is a 403
            etag, body = self.history[key][-1]
            Path(args[args.index('--output') - 1]).write_bytes(body)      # the positional outfile precedes --output json
            return self.ok({'ETag': etag, 'ContentLength': len(body)})
        if operation == 'put-object':
            if self.deny_put:
                return self.error('AccessDenied', 'PutObject')
            conditions = [name for name in ('--if-match', '--if-none-match') if name in args]
            if len(conditions) != 1:
                raise AssertionError('every write must carry exactly one condition: %r' % conditions)
            if '--server-side-encryption' not in args or option('--server-side-encryption') != 'aws:kms' or option('--ssekms-key-id') != KMS:
                raise AssertionError('writes must be SSE-KMS under the store key')
            if self.hook:
                hook, self.hook = self.hook, None
                hook(self)
            if self.fail_put_with:
                return self.error(self.fail_put_with, 'PutObject')
            current = self.history.get(key)
            if conditions == ['--if-none-match']:
                if option('--if-none-match') != '*':
                    raise AssertionError('If-None-Match must be *')
                if current:
                    return self.error('PreconditionFailed', 'PutObject')
            else:
                if not current:
                    return self.error('NoSuchKey', 'PutObject')
                if current[-1][0] != option('--if-match'):
                    return self.error('PreconditionFailed', 'PutObject')
            self.history.setdefault(key, []).append((self.etag(), Path(option('--body')).read_bytes()))
            return self.ok({'ETag': self.history[key][-1][0], 'ServerSideEncryption': 'aws:kms'})
        raise AssertionError('unexpected operation ' + operation)

    @staticmethod
    def ok(payload):
        return subprocess.CompletedProcess([], 0, json.dumps(payload).encode(), b'')

    @staticmethod
    def error(code, operation):
        message = 'An error occurred (%s) when calling the %s operation: secret-bucket/secret-key' % (code, operation)
        return subprocess.CompletedProcess([], 254, b'', message.encode())

    def writes(self):
        return [c for c in self.commands if 'put-object' in c]


def entry(name, data):
    return {'name': name, 'sha256': sha(data), 'bytes': len(data), 'url': 'https://x/' + name}


GOOD = b'good-artifact-bytes'
ENTRY = entry('thing', GOOD)
KEY = ac.object_key(ENV, ENTRY['sha256'])


def source(url):
    if url != ENTRY['url']:
        raise ac.SourceUnavailable()
    return GOOD


def acquire(aws, **kw):
    client = cli.ChainStoreAwsCli('ap-south-1', run=aws)
    return ac.acquire_entries(client, BUCKET, ACCOUNT, KMS, ENV, [ENTRY], fetch=kw.pop('fetch', source), sleep=lambda s: None, **kw)


class ThroughTheAdapter(unittest.TestCase):
    def test_an_absent_object_is_fetched_and_written_with_if_none_match_only(self):
        aws = Aws()
        self.assertEqual(acquire(aws)['fetched'], 1)
        (write,) = aws.writes()
        self.assertIn('--if-none-match', write)
        self.assertNotIn('--if-match', write)
        self.assertEqual(aws.history[KEY][-1][1], GOOD)

    def test_a_corrupt_object_is_repaired_with_an_etag_condition_taken_from_the_store(self):
        aws = Aws()
        aws.seed(KEY, b'corrupt-artifact-bytes')       # same size as GOOD? no: different size, found from the listing
        bad_etag = aws.history[KEY][-1][0]
        self.assertEqual(acquire(aws)['repaired'], 1)
        (write,) = aws.writes()
        self.assertEqual(write[write.index('--if-match') + 1], bad_etag)     # the quoted ETag, exactly as S3 returned it
        self.assertNotIn('--if-none-match', write)
        self.assertEqual(aws.history[KEY][-1][1], GOOD)
        self.assertEqual(len(aws.history[KEY]), 2)

    def test_same_size_corruption_is_found_by_the_content_check_and_uses_the_etag_from_the_read(self):
        aws = Aws()
        aws.seed(KEY, b'x' * len(GOOD))
        self.assertEqual(acquire(aws)['repaired'], 1)

    def test_a_valid_object_is_reused_and_never_written(self):
        aws = Aws()
        aws.seed(KEY, GOOD)
        report = acquire(aws, fetch=lambda url: (_ for _ in ()).throw(AssertionError('no download')))
        self.assertEqual((report['reused'], report['fetched']), (1, 0))
        self.assertEqual(aws.writes(), [])

    def test_the_object_changed_after_the_cache_was_inspected_and_is_now_valid(self):
        aws = Aws()
        aws.seed(KEY, b'x' * len(GOOD))                  # the listing will show the bad object ...
        original = aws.__call__

        def listing_then_fix(command, **kw):
            result = original(command, **kw)
            if 'list-object-versions' in command:
                aws.history[KEY].append((aws.etag(), GOOD))     # ... and another writer repairs it before we read
            return result
        client = cli.ChainStoreAwsCli('ap-south-1', run=listing_then_fix)
        report = ac.acquire_entries(client, BUCKET, ACCOUNT, KMS, ENV, [ENTRY], fetch=lambda u: (_ for _ in ()).throw(AssertionError('no download')),
                                    sleep=lambda s: None)
        self.assertEqual((report['reused'], report['repaired']), (1, 0))
        self.assertEqual(aws.writes(), [])

    def test_the_object_changed_after_the_cache_was_inspected_and_is_now_corrupt_differently(self):
        aws = Aws()
        aws.seed(KEY, GOOD)                              # the listing shows a valid-looking object ...
        original = aws.__call__

        def listing_then_damage(command, **kw):
            result = original(command, **kw)
            if 'list-object-versions' in command:
                aws.history[KEY].append((aws.etag(), b'y' * len(GOOD)))   # ... which is replaced by bad bytes before we read it
            return result
        client = cli.ChainStoreAwsCli('ap-south-1', run=listing_then_damage)
        report = ac.acquire_entries(client, BUCKET, ACCOUNT, KMS, ENV, [ENTRY], fetch=source, sleep=lambda s: None)
        self.assertEqual(report['repaired'], 1)
        (write,) = aws.writes()
        self.assertEqual(write[write.index('--if-match') + 1], aws.history[KEY][1][0])     # the ETag of the version actually read

    def test_a_conflict_after_the_repair_was_decided_leaves_the_other_writers_valid_object(self):
        aws = Aws()
        aws.seed(KEY, b'corrupt-artifact-bytes')
        aws.hook = lambda a: a.history[KEY].append((a.etag(), GOOD))    # another repair lands between our read and our write
        report = acquire(aws)
        self.assertEqual((report['reused'], report['repaired']), (1, 0))
        self.assertEqual(len(aws.writes()), 1)                          # our If-Match write was attempted and refused
        self.assertEqual([body for _, body in aws.history[KEY]], [b'corrupt-artifact-bytes', GOOD])   # and added no version
        self.assertEqual(len(aws.history[KEY]), 2)

    def test_a_conflict_that_leaves_another_bad_object_fails_closed(self):
        aws = Aws()
        aws.seed(KEY, b'corrupt-artifact-bytes')
        aws.hook = lambda a: a.history[KEY].append((a.etag(), b'something-else-bad!!'))
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            acquire(aws)
        self.assertEqual(caught.exception.failures, [('ambiguous', 'thing')])
        self.assertEqual(len(aws.history[KEY]), 2)

    def test_a_concurrent_create_between_inspection_and_write_is_reused(self):
        aws = Aws()
        aws.hook = lambda a: a.seed(KEY, GOOD)
        report = acquire(aws)
        self.assertEqual((report['reused'], report['fetched']), (1, 0))
        self.assertEqual(len(aws.history[KEY]), 1)

    def test_a_concurrent_request_conflict_is_handled_like_a_lost_race(self):
        aws = Aws()
        aws.fail_put_with = 'ConditionalRequestConflict'
        aws.hook = lambda a: a.seed(KEY, GOOD)
        self.assertEqual(acquire(aws)['reused'], 1)

    def test_an_if_match_on_a_vanished_object_is_ambiguous_not_a_blind_write(self):
        aws = Aws()
        aws.seed(KEY, b'corrupt-artifact-bytes')
        aws.hook = lambda a: a.history.pop(KEY)
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            acquire(aws)
        self.assertEqual(caught.exception.failures, [('ambiguous', 'thing')])

    def test_a_denied_write_is_reported_as_denied_and_hides_the_store_message(self):
        aws = Aws()
        aws.deny_put = True
        with self.assertRaises(ac.AcquisitionFailed) as caught:
            acquire(aws)
        self.assertEqual(caught.exception.failures, [('denied', 'thing')])
        self.assertNotIn('secret', str(caught.exception))

    def test_no_command_ever_writes_unconditionally_or_deletes(self):
        aws = Aws()
        aws.seed(KEY, b'corrupt-artifact-bytes')
        acquire(aws)
        for command in aws.commands:
            self.assertFalse(any(word in command for word in ('delete-object', 'delete-objects', 'delete-object-version')))
        for write in aws.writes():
            self.assertEqual(sum(name in write for name in ('--if-match', '--if-none-match')), 1)


if __name__ == '__main__':
    unittest.main()

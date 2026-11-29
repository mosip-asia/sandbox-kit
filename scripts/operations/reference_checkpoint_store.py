"""Version-specific, KMS-encrypted immutable checkpoint transport.

Only the explicitly invoked methods contact AWS. Importing and tests create no
cloud resources. An existing, reviewed Object-Lock-enabled bucket is required.
The checkpoint digest and version reference must survive outside the runner.
"""
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import re

from reference_runtime import read_bound


class CheckpointStore:
    def __init__(self, commands, review):
        fields = {'profile', 'region', 'account_id', 'bucket', 'kms_key_arn', 'environment',
                  'operation_id', 'retain_until', 'prefix'}
        if set(review) != fields:
            raise ValueError('Exact independent checkpoint storage review required')
        if not re.fullmatch('[0-9]{12}', review['account_id']) or not re.fullmatch('[a-z0-9][a-z0-9-]{1,61}[a-z0-9]', review['bucket']):
            raise ValueError('Reviewed storage account and bucket required')
        for field in ('profile', 'region', 'environment', 'operation_id'):
            if not isinstance(review[field], str) or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9-]{0,99}', review[field]):
                raise ValueError('Invalid checkpoint scope')
        if review['environment'] == 'shared' or commands.environment != review['environment']:
            raise ValueError('Checkpoint store must match guarded ordinary environment')
        if review['prefix'] != 'environments/' + review['environment'] + '/checkpoints/' + review['operation_id'] + '/':
            raise ValueError('Checkpoint prefix must bind environment and operation')
        if not re.fullmatch('arn:aws:kms:' + re.escape(review['region']) + ':' + review['account_id'] + r':key/[a-zA-Z0-9-]+', review['kms_key_arn']):
            raise ValueError('Exact same-region/account KMS key ARN required')
        retention = datetime.datetime.fromisoformat(review['retain_until'].replace('Z', '+00:00'))
        if retention.tzinfo is None or not commands.expiry < retention <= commands.now() + datetime.timedelta(days=7):
            raise ValueError('Checkpoint retention must exceed the run deadline and be at most seven days')
        self.commands, self.review, self.sequence = commands, dict(review), 0
        self.identity_checked = False
        self.published = {}

    def _call(self, operation, arguments):
        self.sequence += 1
        argv = ['aws', '--profile', self.review['profile'], '--region', self.review['region'],
                '--no-cli-pager', 's3api', operation, '--expected-bucket-owner', self.review['account_id'],
                '--bucket', self.review['bucket'], *arguments]
        raw = self.commands.invoke('checkpoint-' + str(self.sequence) + '-' + operation, argv, timeout=120)
        return json.loads(raw)

    def _identity(self):
        if not self.identity_checked:
            self.sequence += 1
            raw = self.commands.invoke('checkpoint-' + str(self.sequence) + '-identity',
                ['aws', '--profile', self.review['profile'], '--region', self.review['region'], '--no-cli-pager',
                 'sts', 'get-caller-identity'], timeout=30)
            if json.loads(raw).get('Account') != self.review['account_id']:
                raise ValueError('Checkpoint AWS identity differs from reviewed account')
            self.identity_checked = True

    def publish(self, path, expected_sha256, retained_reference=None):
        raw = read_bound(path, expected_sha256)
        if not raw or len(raw) > 8 * 1024 * 1024:
            raise ValueError('Checkpoint bundle must be bounded and nonempty')
        self._identity()
        prior = retained_reference or self.published.get(expected_sha256)
        if prior is not None:
            if prior.get('sha256') != expected_sha256:
                raise ValueError('Retained checkpoint reference differs from bundle bytes')
            self._verify(prior)
            return {'sha256': expected_sha256, 'reference': json.dumps(prior, sort_keys=True)}
        key = self.review['prefix'] + expected_sha256 + '.json'
        result = self._call('put-object', ['--key', key, '--body', str(Path(path).absolute()),
            '--if-none-match', '*', '--server-side-encryption', 'aws:kms', '--ssekms-key-id', self.review['kms_key_arn'],
            '--object-lock-mode', 'COMPLIANCE', '--object-lock-retain-until-date', self.review['retain_until'],
            '--checksum-algorithm', 'SHA256', '--metadata', 'sha256=' + expected_sha256])
        if result.get('ChecksumSHA256') != base64.b64encode(bytes.fromhex(expected_sha256)).decode():
            raise ValueError('S3 upload checksum differs from checkpoint bytes')
        version = result.get('VersionId')
        if not isinstance(version, str) or not version or version == 'null':
            raise ValueError('Immutable versioned checkpoint receipt required')
        reference = {'bucket': self.review['bucket'], 'key': key, 'version_id': version,
                     'sha256': expected_sha256, 'retain_until': self.review['retain_until']}
        self._verify(reference)
        self.published[expected_sha256] = reference
        return {'sha256': expected_sha256, 'reference': json.dumps(reference, sort_keys=True)}

    def _verify(self, reference, key=None):
        if set(reference) != {'bucket', 'key', 'version_id', 'sha256', 'retain_until'} or reference['bucket'] != self.review['bucket'] or reference['retain_until'] != self.review['retain_until']:
            raise ValueError('Checkpoint reference differs from storage review')
        if not re.fullmatch('[0-9a-f]{64}', reference['sha256']) or reference['key'] != (key or self.review['prefix'] + reference['sha256'] + '.json') or not isinstance(reference['version_id'], str) or reference['version_id'] in ('', 'null'):
            raise ValueError('Exact reviewed checkpoint content/version required')
        head = self._call('head-object', ['--key', reference['key'], '--version-id', reference['version_id'], '--checksum-mode', 'ENABLED'])
        if head.get('VersionId') != reference['version_id'] or head.get('ServerSideEncryption') != 'aws:kms' or head.get('SSEKMSKeyId') != self.review['kms_key_arn'] or head.get('Metadata', {}).get('sha256') != reference['sha256'] or head.get('ObjectLockMode') != 'COMPLIANCE':
            raise ValueError('Stored checkpoint encryption, version, digest or retention mode differs')
        if head.get('ChecksumSHA256') != base64.b64encode(bytes.fromhex(reference['sha256'])).decode():
            raise ValueError('Stored checkpoint checksum differs')
        actual = datetime.datetime.fromisoformat(head['ObjectLockRetainUntilDate'].replace('Z', '+00:00'))
        expected = datetime.datetime.fromisoformat(reference['retain_until'].replace('Z', '+00:00'))
        if actual != expected or not isinstance(head.get('ContentLength'), int) or not 0 < head['ContentLength'] <= 8 * 1024 * 1024:
            raise ValueError('Stored checkpoint retention or size differs')

    def download(self, reference, destination, *, _journal_key=None):
        """Reference must come from the independently retained/reviewed receipt."""
        if _journal_key is not None and not re.fullmatch(re.escape(self.review['prefix']) + r'journal/[0-9]{6}-[0-9a-f]{64}\.json', _journal_key):
            raise ValueError('Invalid operation journal object key')
        self._identity(); self._verify(reference, _journal_key)
        destination = Path(destination).absolute()
        if any(p.is_symlink() for p in (destination, *destination.parents)) or destination.exists() or not destination.parent.is_dir() or destination.parent.stat().st_mode & 0o077:
            raise ValueError('Fresh protected checkpoint destination required')
        # Reserve privately before AWS CLI writes; never follow an existing link.
        with open(destination, 'xb', opener=lambda p, flags: os.open(p, flags, 0o600)):
            pass
        self._call('get-object', ['--key', reference['key'], '--version-id', reference['version_id'], str(destination)])
        raw = read_bound(destination, reference['sha256'])
        if not raw or len(raw) > 8 * 1024 * 1024:
            raise ValueError('Downloaded checkpoint size differs')
        if _journal_key is None:
            self.published[reference['sha256']] = dict(reference)
        return {'path': str(destination), 'sha256': hashlib.sha256(raw).hexdigest(), 'runtime_accepted': False}

    def journal_records(self):
        """Discover the complete bounded immutable operation journal, fail closed.

        No mutable 'latest' pointer is trusted. Hidden/deleted entries, forks,
        missing sequence numbers, pagination and repeated versions all require
        explicit reconciliation. Object Lock alone does not prevent delete
        markers or additional versions; both are rejected here.
        """
        self._identity()
        prefix = self.review['prefix'] + 'journal/'
        result = self._call('list-object-versions', ['--prefix', prefix, '--max-keys', '1000', '--no-paginate'])
        if result.get('IsTruncated') or result.get('NextKeyMarker') or result.get('NextVersionIdMarker') or result.get('DeleteMarkers'):
            raise ValueError('Journal listing is incomplete or contains deletion markers')
        rows = result.get('Versions', [])
        if not isinstance(rows, list) or len(rows) > 512:
            raise ValueError('Bounded complete journal version list required')
        records = {}
        for row in rows:
            match = re.fullmatch(re.escape(prefix) + r'([0-9]{6})-([0-9a-f]{64})\.json', row.get('Key', ''))
            if not match or row.get('IsLatest') is not True:
                raise ValueError('Unexpected or superseded operation journal object')
            number, sha = int(match[1]), match[2]
            if number in records or not 1 <= number <= 512:
                raise ValueError('Forked or invalid operation journal sequence')
            reference = {'bucket': self.review['bucket'], 'key': row['Key'], 'version_id': row.get('VersionId'),
                         'sha256': sha, 'retain_until': self.review['retain_until']}
            self._verify(reference, row['Key'])
            records[number] = reference
        if sorted(records) != list(range(1, len(records) + 1)):
            raise ValueError('Operation journal has missing sequence numbers')
        return [records[number] for number in sorted(records)]

    def append_journal(self, path, expected_sha256, previous_records):
        """Write once and verify the exact new immutable journal version.

        The caller holds the external environment lease throughout. A failed or
        uncertain upload is not retried: recover from a new, complete listing.
        """
        if self.journal_records() != previous_records or len(previous_records) >= 512:
            raise ValueError('Operation journal changed or exhausted its bound')
        raw = read_bound(path, expected_sha256)
        if not raw or len(raw) > 8 * 1024 * 1024:
            raise ValueError('Bounded nonempty operation journal required')
        key = self.review['prefix'] + 'journal/' + format(len(previous_records) + 1, '06d') + '-' + expected_sha256 + '.json'
        result = self._call('put-object', ['--key', key, '--body', str(Path(path).absolute()),
            '--if-none-match', '*', '--server-side-encryption', 'aws:kms', '--ssekms-key-id', self.review['kms_key_arn'],
            '--object-lock-mode', 'COMPLIANCE', '--object-lock-retain-until-date', self.review['retain_until'],
            '--checksum-algorithm', 'SHA256', '--metadata', 'sha256=' + expected_sha256])
        if result.get('ChecksumSHA256') != base64.b64encode(bytes.fromhex(expected_sha256)).decode():
            raise ValueError('Journal upload checksum differs')
        reference = {'bucket': self.review['bucket'], 'key': key, 'version_id': result.get('VersionId'),
                     'sha256': expected_sha256, 'retain_until': self.review['retain_until']}
        self._verify(reference, key)
        if self.journal_records() != previous_records + [reference]:
            raise ValueError('Operation journal forked or changed during publication')
        return reference

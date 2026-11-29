"""Create and inspect a persistent environment ownership record in S3.

This is not authentication, authorization or a complete distributed lock.
Ownership is never deleted. A reviewed abandon is a conditional overwrite (If-Match)
that marks the record released, and a later chain acquires by a conditional
overwrite of that exact released version; versioned history keeps every step.
Releasing is only a record transition: callers must first establish that the chain
holds nothing that needs teardown. Callers must authenticate all supplied identity fields and
integrate the check into every mutating entry point before relying on it.

A trusted, independently implemented verifier is required on every operation.
It must establish effective IAM and bucket protections against object deletion,
version deletion, rollback, unconditional overwrite and versioning suspension
for all relevant principals. A callback returning True is only an attestation,
not proof of those protections. Policy checks and the history-list-to-put window
are not atomic, so protections must remain enforced throughout. No read or state
transition authorizes an execution or a retry; reconciliation and authorization
are separate caller responsibilities.
"""
import json
import re
import chain_store_aws_cli


def _valid_history_version(row):
    return isinstance(row.get("VersionId"), str) and row["VersionId"] not in ("", "null") and type(row.get("IsLatest")) is bool


class OwnershipConflict(ValueError):
    """An ownership record already exists or a conditional acquisition raced."""


_TOKEN = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}\Z')
_REVISION = re.compile(r'[0-9a-f]{40}\Z')
_KMS = re.compile(r'arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[a-zA-Z0-9-]+\Z')
_MAX_BODY = 1024 * 1024
_FIELDS = {'schema', 'environment', 'chain_id', 'deployment_generation', 'revision', 'authorization_id'}


def _token(value):
    return isinstance(value, str) and _TOKEN.fullmatch(value) is not None


def _version(value):
    return isinstance(value, str) and value not in ('', 'null')


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate ownership field')
        result[key] = value
    return result


def _validate(record, environment):
    if not isinstance(record, dict) or set(record) not in (_FIELDS, _FIELDS | {'status'}):
        raise ValueError('Invalid ownership fields')
    if 'status' in record and record['status'] != 'released':
        raise ValueError('Invalid ownership status')
    if type(record['schema']) is not int or record['schema'] != 1 or record['environment'] != environment:
        raise ValueError('Invalid ownership schema or environment')
    if not all(_token(record[k]) for k in ('chain_id', 'deployment_generation', 'authorization_id')):
        raise ValueError('Invalid ownership identity')
    if not isinstance(record['revision'], str) or not _REVISION.fullmatch(record['revision']):
        raise ValueError('Invalid ownership revision')


class ChainOwnership:
    def __init__(self, client, bucket, account_id, kms_key_arn, environment, *, storage_protection_verifier=None):
        if not isinstance(bucket, str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', bucket):
            raise ValueError('Invalid bucket')
        if not isinstance(account_id, str) or not re.fullmatch(r'[0-9]{12}', account_id):
            raise ValueError('Invalid expected bucket owner')
        if not isinstance(kms_key_arn, str) or not _KMS.fullmatch(kms_key_arn) or kms_key_arn.split(':')[4] != account_id:
            raise ValueError('An exact same-account KMS key ARN is required')
        if not _token(environment) or environment == 'shared':
            raise ValueError('An ordinary environment is required')
        if not callable(storage_protection_verifier):
            raise ValueError('Independently verified storage protections required')
        self.storage_protection_verifier = storage_protection_verifier
        self.client, self.bucket, self.account_id = client, bucket, account_id
        self.kms_key_arn, self.environment = kms_key_arn, environment
        self.key = 'environments/' + environment + '/chain-ownership.json'

    def _args(self):
        return {'Bucket': self.bucket, 'ExpectedBucketOwner': self.account_id}

    def _history(self, key):
        # The trusted verifier must prevent deletion, rollback, unconditional
        # overwrite, and versioning suspension during this list/put window.
        args = {**self._args(), 'Prefix': key}
        result = []
        markers = set()
        while True:
            page = self.client.list_object_versions(**args)
            for kind in ('Versions', 'DeleteMarkers'):
                rows = page.get(kind, [])
                if not isinstance(rows, list):
                    raise ValueError('Invalid storage history response')
                for row in rows:
                    if not isinstance(row, dict) or not isinstance(row.get('Key'), str):
                        raise ValueError('Invalid storage history entry')
                    if row['Key'] == key:
                        if not _valid_history_version(row):
                            raise ValueError('Invalid storage history version')
                        result.append((kind, row['VersionId'], row['IsLatest']))
            truncated = page.get('IsTruncated', False)
            if type(truncated) is not bool:
                raise ValueError('Invalid history pagination')
            if not truncated:
                return result
            key_marker, version_marker = page.get('NextKeyMarker'), page.get('NextVersionIdMarker')
            if not isinstance(key_marker, str) or not isinstance(version_marker, str) or not key_marker or not version_marker or (key_marker, version_marker) in markers:
                raise ValueError('Invalid history pagination')
            markers.add((key_marker, version_marker))
            args.update(KeyMarker=key_marker, VersionIdMarker=version_marker)

    def _versioning(self):
        # This invokes a trusted independent verifier. A boolean or callback
        # alone does not establish that IAM and bucket controls are effective.
        if self.storage_protection_verifier() is not True:
            raise ValueError('Storage protection verification failed')
        if self.client.get_bucket_versioning(**self._args()).get('Status') != 'Enabled':
            raise ValueError('Ownership requires enabled bucket versioning')

    def _read(self, version_id=None):
        args = {**self._args(), 'Key': self.key}
        if version_id is not None:
            if not _version(version_id):
                raise ValueError('Invalid ownership version')
            args['VersionId'] = version_id
        response = self.client.get_object(**args)
        stream = response.get('Body')
        try:
            if response.get('ServerSideEncryption') != 'aws:kms' or response.get('SSEKMSKeyId') != self.kms_key_arn:
                raise ValueError('Ownership encryption differs')
            actual_version = response.get('VersionId')
            if not _version(actual_version) or (version_id is not None and actual_version != version_id):
                raise ValueError('Ownership version differs')
            raw = stream.read(_MAX_BODY + 1)
            if not isinstance(raw, bytes) or not 0 < len(raw) <= _MAX_BODY:
                raise ValueError('Ownership record must be bounded nonempty bytes')
            record = json.loads(raw, object_pairs_hook=_unique)
            _validate(record, self.environment)
            self._etag = response.get('ETag')
            return record, actual_version
        finally:
            if stream is not None and hasattr(stream, 'close'):
                stream.close()

    def read(self):
        """Read current ownership; a missing record is not an acquisition."""
        self._versioning()
        return self._read()

    def read_if_present(self):
        """The current record, or None when the environment was never owned (no history at all; a read error is never read as absence)."""
        self._versioning()
        return self._read()[0] if self._history(self.key) else None

    def _put(self, record, condition):
        body = json.dumps(record, sort_keys=True, separators=(',', ':')).encode()
        try:
            result = self.client.put_object(**self._args(), Key=self.key, Body=body, **condition,
                ServerSideEncryption='aws:kms', SSEKMSKeyId=self.kms_key_arn, ContentType='application/json')
        except Exception as exc:
            code = chain_store_aws_cli.error_code(exc)
            if code in {'PreconditionFailed', 'ConditionalRequestConflict', '412', '409'}:
                raise OwnershipConflict('Environment ownership write conflicted') from exc
            raise
        version = result.get('VersionId')
        if not _version(version):
            raise ValueError('S3 did not return a versioned receipt; reconcile before retrying')
        stored, actual_version = self._read(version)
        if stored != record:
            raise ValueError('Stored ownership identity differs')
        return stored, actual_version

    def _current(self, history):
        """The one live ownership version: object versions only, exactly one latest, no delete markers."""
        latest = [row for row in history if row[2] is True]
        if not history or any(row[0] != 'Versions' for row in history) or len(latest) != 1:
            raise OwnershipConflict('Ownership history is ambiguous')
        record, version = self._read()
        if version != latest[0][1] or not self._etag:
            raise OwnershipConflict('Ownership changed during the read')
        return record, self._etag

    def acquire(self, *, chain_id, deployment_generation, revision, authorization_id):
        """Acquire an empty environment once, or take over a record that was explicitly released."""
        record = {'schema': 1, 'environment': self.environment, 'chain_id': chain_id,
                  'deployment_generation': deployment_generation, 'revision': revision,
                  'authorization_id': authorization_id}
        _validate(record, self.environment)
        self._versioning()
        history = self._history(self.key)
        if not history:
            return self._put(record, {'IfNoneMatch': '*'})
        try:
            current, etag = self._current(history)
        except Exception:
            raise OwnershipConflict('Existing ownership history prevents acquisition') from None
        if current.get('status') != 'released':
            raise OwnershipConflict('Existing ownership history prevents acquisition')
        return self._put(record, {'IfMatch': etag})

    def release(self, *, chain_id, deployment_generation, revision, authorization_id):
        """Mark this exact held record released (conditional overwrite). Nothing is deleted."""
        expected = {'schema': 1, 'environment': self.environment, 'chain_id': chain_id,
                    'deployment_generation': deployment_generation, 'revision': revision,
                    'authorization_id': authorization_id}
        _validate(expected, self.environment)
        self._versioning()
        current, etag = self._current(self._history(self.key))
        if current != expected:
            raise OwnershipConflict('Environment is not held by this ownership identity')
        return self._put(dict(expected, status='released'), {'IfMatch': etag})

    def require_owner(self, *, chain_id, deployment_generation, revision, authorization_id):
        """Check supplied fields against the current record; does not authenticate them."""
        record, version = self.read()
        expected = {'schema': 1, 'environment': self.environment, 'chain_id': chain_id,
                    'deployment_generation': deployment_generation, 'revision': revision,
                    'authorization_id': authorization_id}
        _validate(expected, self.environment)
        if record != expected:
            raise OwnershipConflict('Environment is held by another ownership identity')
        return version

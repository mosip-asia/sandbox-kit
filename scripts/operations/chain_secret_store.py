"""Generation-scoped conditional secret storage using an injected S3 client.

The caller must validate authorization and persist the deployment generation
before use. This primitive neither generates values nor deletes any versions.

A trusted, independently implemented verifier is required on every operation.
It must establish effective IAM and bucket protections against object deletion,
version deletion, rollback, unconditional overwrite and versioning suspension
for all relevant principals. A callback returning True is only an attestation,
not proof of those protections. Policy checks and the history-list-to-put window
are not atomic, so protections must remain enforced throughout. No read or state
transition authorizes an execution or a retry; reconciliation and authorization
are separate caller responsibilities.
"""
import hmac
import re
import chain_store_aws_cli


def _valid_history_version(row):
    return isinstance(row.get("VersionId"), str) and row["VersionId"] not in ("", "null") and type(row.get("IsLatest")) is bool


_TOKEN = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}\Z')
_KMS_KEY = re.compile(r'arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[a-zA-Z0-9-]+\Z')
_MAX_BYTES = 64 * 1024 * 1024


def _token(value):
    return isinstance(value, str) and _TOKEN.fullmatch(value) is not None


def _version(value):
    return isinstance(value, str) and value not in ('', 'null')


class ChainSecretStore:
    def __init__(self, client, bucket, account_id, kms_key_arn, environment, deployment_generation, *, storage_protection_verifier=None):
        if not isinstance(bucket, str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', bucket):
            raise ValueError('Invalid bucket')
        if not isinstance(account_id, str) or not re.fullmatch(r'[0-9]{12}', account_id):
            raise ValueError('Invalid expected bucket owner')
        if not isinstance(kms_key_arn, str) or not _KMS_KEY.fullmatch(kms_key_arn) or kms_key_arn.split(':')[4] != account_id:
            raise ValueError('An exact same-account KMS key ARN is required')
        if not _token(environment) or environment == 'shared' or not _token(deployment_generation):
            raise ValueError('Ordinary environment and deployment generation required')
        if not callable(storage_protection_verifier):
            raise ValueError('Independently verified storage protections required')
        self.storage_protection_verifier = storage_protection_verifier
        self.client, self.bucket, self.account_id = client, bucket, account_id
        self.kms_key_arn = kms_key_arn
        self.prefix = 'environments/' + environment + '/generations/' + deployment_generation + '/generated-secrets/'

    def _args(self):
        return {'Bucket': self.bucket, 'ExpectedBucketOwner': self.account_id}

    def _key(self, name):
        if not _token(name):
            raise ValueError('Invalid generated secret name')
        return self.prefix + name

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
            raise ValueError('Generated secret storage requires enabled bucket versioning')

    def _read(self, name, version_id=None):
        args = {**self._args(), 'Key': self._key(name)}
        if version_id is not None:
            if not _version(version_id):
                raise ValueError('Invalid stored version')
            args['VersionId'] = version_id
        response = self.client.get_object(**args)
        stream = response.get('Body')
        try:
            if response.get('ServerSideEncryption') != 'aws:kms' or response.get('SSEKMSKeyId') != self.kms_key_arn:
                raise ValueError('Stored secret encryption differs')
            actual_version = response.get('VersionId')
            if not _version(actual_version) or (version_id is not None and actual_version != version_id):
                raise ValueError('Stored secret version differs')
            value = stream.read(_MAX_BYTES + 1)
            if not isinstance(value, bytes) or not 0 < len(value) <= _MAX_BYTES:
                raise ValueError('Stored secret must be bounded nonempty bytes')
            return value, actual_version
        finally:
            if stream is not None and hasattr(stream, 'close'):
                stream.close()

    def _read_unique_current(self, name, history):
        if len(history) != 1 or history[0][0] != 'Versions' or history[0][2] is not True:
            raise ValueError('Existing secret history is ambiguous')
        stored, version = self._read(name)
        if version != history[0][1]:
            raise ValueError('Secret history changed during read')
        return stored, version

    def read(self, name):
        """Return the current stored value and version; missing objects fail."""
        self._versioning()
        return self._read_unique_current(name, self._history(self._key(name)))

    def create_or_read(self, name, value):
        """Return the stored value and version after an atomic create or conflict.

        Read first when resuming a known generation; a proposed value must never
        be used without this method's returned stored value.
        """
        key = self._key(name)
        if not isinstance(value, bytes) or not 0 < len(value) <= _MAX_BYTES:
            raise ValueError('Generated secret must be bounded nonempty bytes')
        self._versioning()
        history = self._history(key)
        if history:
            # Only a single current live version can be a conditional-create
            # winner. Markers or multiple versions are ambiguous, so stop.
            return self._read_unique_current(name, history)
        try:
            result = self.client.put_object(**self._args(), Key=key, Body=value,
                IfNoneMatch='*', ServerSideEncryption='aws:kms', SSEKMSKeyId=self.kms_key_arn,
                ContentType='application/octet-stream')
        except Exception as exc:
            code = chain_store_aws_cli.error_code(exc)
            if code in {'PreconditionFailed', 'ConditionalRequestConflict', '412', '409'}:
                return self._read_unique_current(name, self._history(key))
            raise
        version = result.get('VersionId')
        if not _version(version):
            raise ValueError('S3 did not return a versioned receipt; reconcile before retrying')
        stored, stored_version = self._read(name, version)
        if not hmac.compare_digest(stored, value):
            raise ValueError('Stored secret differs from submitted value')
        return stored, stored_version

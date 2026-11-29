"""Write-once storage for an initial scoped chain authorization.

Caller authentication and permission checks happen before create(). Stored
authorizations are immutable and are never treated as execution approvals.
"""
import hashlib
import json
import re

import chain_authorization
import chain_store_aws_cli


_TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_KMS = re.compile(r'arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+\Z')
_MAX_BYTES = 1024 * 1024


def _version(value):
    return isinstance(value, str) and value not in ('', 'null')


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate authorization field')
        result[key] = value
    return result


class AuthorizationConflict(ValueError):
    """The authorization identity already has object history."""


class ChainAuthorizationStore:
    def __init__(self, client, bucket, account_id, kms_key_arn, environment, *,
                 storage_protection_verifier=None):
        if (not isinstance(bucket, str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', bucket) or
                not isinstance(account_id, str) or not re.fullmatch(r'[0-9]{12}', account_id) or
                not isinstance(kms_key_arn, str) or not _KMS.fullmatch(kms_key_arn) or
                kms_key_arn.split(':')[4] != account_id or not isinstance(environment, str) or
                not _TOKEN.fullmatch(environment) or environment == 'shared' or
                not callable(storage_protection_verifier)):
            raise ValueError('Registered protected authorization storage is required')
        self.client, self.bucket, self.account_id = client, bucket, account_id
        self.kms_key_arn, self.environment = kms_key_arn, environment
        self.storage_protection_verifier = storage_protection_verifier
        self.phase = 'authorization_write'

    def _key(self, authorization_id):
        if not isinstance(authorization_id, str) or not _TOKEN.fullmatch(authorization_id):
            raise ValueError('Invalid authorization identity')
        return 'environments/' + self.environment + '/authorizations/' + authorization_id + '.json'

    def _args(self):
        return {'Bucket': self.bucket, 'ExpectedBucketOwner': self.account_id}

    def _versioning(self):
        if self.storage_protection_verifier() is not True:
            raise ValueError('Protected authorization storage verification failed')
        if self.client.get_bucket_versioning(**self._args()).get('Status') != 'Enabled':
            raise ValueError('Authorization storage requires enabled bucket versioning')

    def _history(self, key):
        args = {**self._args(), 'Prefix': key}
        result, markers = [], set()
        while True:
            page = self.client.list_object_versions(**args)
            for kind in ('Versions', 'DeleteMarkers'):
                rows = page.get(kind, [])
                if not isinstance(rows, list):
                    raise ValueError('Malformed authorization history')
                for row in rows:
                    if not isinstance(row, dict) or not isinstance(row.get('Key'), str):
                        raise ValueError('Malformed authorization history')
                    if row['Key'] == key:
                        if not _version(row.get('VersionId')) or type(row.get('IsLatest')) is not bool:
                            raise ValueError('Malformed authorization version')
                        result.append((kind, row['VersionId'], row['IsLatest']))
            truncated = page.get('IsTruncated')
            if type(truncated) is not bool:
                raise ValueError('Malformed authorization pagination')
            if not truncated:
                return result
            next_key, next_version = page.get('NextKeyMarker'), page.get('NextVersionIdMarker')
            marker = (next_key, next_version)
            if not all(isinstance(item, str) and item for item in marker) or marker in markers:
                raise ValueError('Malformed authorization pagination')
            markers.add(marker)
            args.update(KeyMarker=next_key, VersionIdMarker=next_version)

    def _read(self, key, version_id=None):
        args = {**self._args(), 'Key': key}
        if version_id is not None:
            args['VersionId'] = version_id
        response = self.client.get_object(**args)
        stream = response.get('Body')
        try:
            version = response.get('VersionId')
            if (response.get('ServerSideEncryption') != 'aws:kms' or
                    response.get('SSEKMSKeyId') != self.kms_key_arn or
                    not _version(version) or (version_id is not None and version != version_id) or
                    not response.get('ETag')):
                raise ValueError('Stored authorization metadata differs')
            raw = stream.read(_MAX_BYTES + 1)
            if not isinstance(raw, bytes) or not raw or len(raw) > _MAX_BYTES:
                raise ValueError('Stored authorization is empty or too large')
            value = json.loads(raw, object_pairs_hook=_unique)
            if (not isinstance(value, dict) or value.get('id') != key.rsplit('/', 1)[-1][:-5] or
                    set(value) != chain_authorization.AUTH_FIELDS):
                raise ValueError('Stored authorization identity differs')
            return value, version, hashlib.sha256(raw).hexdigest()
        finally:
            if stream is not None and hasattr(stream, 'close'):
                stream.close()

    def create(self, authorization, verified_context, now):
        """Persist one authorization after its authenticated scope has been validated."""
        if not isinstance(authorization, dict) or set(authorization) != chain_authorization.AUTH_FIELDS:
            raise ValueError('Invalid initial authorization')
        environments = authorization.get('environments')
        if not isinstance(environments, dict) or set(environments) != {self.environment}:
            raise ValueError('Authorization does not name this environment alone')
        request = {name: authorization[name] for name in chain_authorization.REQUEST_FIELDS
                   if name not in ('recovery_attempt',)}
        request['recovery_attempt'] = 0
        chain_authorization.validate(authorization, request, verified_context, now)
        raw = json.dumps(authorization, sort_keys=True, separators=(',', ':')).encode()
        if len(raw) > _MAX_BYTES:
            raise ValueError('Authorization exceeds size limit')
        self.phase = 'authorization_write_storage_check'
        self._versioning()
        key = self._key(authorization['id'])
        self.phase = 'authorization_write_history'
        if self._history(key):
            raise AuthorizationConflict('Authorization history already exists')
        self.phase = 'authorization_write_put'
        try:
            response = self.client.put_object(**self._args(), Key=key, Body=raw,
                ContentType='application/json', IfNoneMatch='*', ServerSideEncryption='aws:kms',
                SSEKMSKeyId=self.kms_key_arn)
        except Exception as exc:
            code = chain_store_aws_cli.error_code(exc)
            if code in {'PreconditionFailed', 'ConditionalRequestConflict', '412', '409'}:
                raise AuthorizationConflict('Authorization write conflicted') from exc
            raise
        version = response.get('VersionId')
        if not _version(version):
            raise ValueError('Authorization write could not be confirmed; reconcile before retrying')
        self.phase = 'authorization_write_readback'
        stored, actual_version, digest = self._read(key, version)
        if stored != authorization or actual_version != version or digest != hashlib.sha256(raw).hexdigest():
            raise ValueError('Stored authorization differs from the submitted authorization')
        return {'key': key, 'version_id': version, 'sha256': digest}

    def read(self, authorization_id):
        """Read the unique current version; callers still validate expiry and caller context."""
        self._versioning()
        key = self._key(authorization_id)
        history = self._history(key)
        if len(history) != 1 or history[0][0] != 'Versions' or history[0][2] is not True:
            raise ValueError('Authorization history is absent or ambiguous')
        value, version, digest = self._read(key)
        if version != history[0][1] or value['id'] != authorization_id:
            raise ValueError('Authorization history changed during read')
        return value, version, digest

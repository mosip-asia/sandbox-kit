"""Small AWS CLI adapter exposing the S3 client methods used by chain stores."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


_ACCOUNT = re.compile(r'[0-9]{12}\Z')


def error_code(error):
    """The S3 error code of a failed call, from either client: boto's ClientError keeps it in ``response['Error']['Code']``; the AWS CLI adapter (ChainStoreAwsCli) puts a
    bare token in ``code``. A caller that reads only the boto form never recognises a conditional-write conflict through the adapter the chains use."""
    code = getattr(error, 'code', None)
    if isinstance(code, str) and code:
        return code
    response = getattr(error, 'response', None)
    value = response.get('Error', {}).get('Code') if isinstance(response, dict) and isinstance(response.get('Error'), dict) else None
    return value if isinstance(value, str) and value else None


class _ObjectBody:
    """File-like response body whose private temporary directory is cleaned on close."""
    def __init__(self, directory, stream):
        self._directory = directory
        self._stream = stream

    def read(self, size=-1):
        return self._stream.read(size)

    def close(self):
        if not self._stream.closed:
            self._stream.close()
        if self._directory is not None:
            self._directory.cleanup()
            self._directory = None


class ChainStoreAwsCli:
    """Adapt boto-style S3 calls to single, non-retrying AWS CLI invocations.

    ``run`` is injectable for tests and follows subprocess.run's argument and
    result conventions. CLI output and diagnostics are never surfaced.
    """
    concurrent_reads = True      # every get_object runs its own CLI process into its own temporary directory, so reads of immutable versions may overlap
    def __init__(self, region, *, executable='aws', run=subprocess.run, timeout=3600):
        if not isinstance(region, str) or not re.fullmatch(r'[a-z]{2}(?:-gov)?-[a-z]+-[0-9]', region):
            raise ValueError('Invalid AWS region')
        if not isinstance(executable, str) or not executable or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError('Invalid AWS CLI configuration')
        self.region, self.executable, self.run, self.timeout = region, executable, run, timeout

    @staticmethod
    def _base(operation, kwargs):
        bucket = kwargs.get('Bucket')
        owner = kwargs.get('ExpectedBucketOwner')
        if not isinstance(bucket, str) or not bucket or '/' in bucket or not isinstance(owner, str) or not _ACCOUNT.fullmatch(owner):
            raise ValueError('Bucket and expected bucket owner are required')
        args = ['s3api', operation, '--bucket', bucket, '--expected-bucket-owner', owner]
        return args

    def _invoke(self, args, *, output=True, stdin=None):
        command = [self.executable, '--no-cli-pager', '--region', self.region, *args]
        if output:
            command += ['--output', 'json']
        try:
            result = self.run(command, input=stdin, capture_output=True, check=False, timeout=self.timeout)
        except Exception as exc:
            failure = RuntimeError('AWS S3 operation failed')
            failure.code = 'Timeout' if isinstance(exc, subprocess.TimeoutExpired) else 'LaunchFailed'
            raise failure from None
        if result.returncode != 0:
            failure = RuntimeError('AWS S3 operation failed')
            # Only a bare AWS error-code token is kept; messages may hold identifiers.
            detail = result.stderr if isinstance(result.stderr, (bytes, str)) else b''
            if isinstance(detail, bytes):
                detail = detail.decode('utf-8', 'replace')
            match = re.search(r'An error occurred \(([A-Za-z0-9]{1,40})\)', detail)
            failure.code = (match.group(1) if match else
                            'Usage' if re.search(r'usage:|Unknown options?|Invalid (?:type|value)|Parameter validation', detail) else 'Unknown')
            raise failure
        return result.stdout if output else b''

    def _json(self, args):
        raw = self._invoke(args)
        if not isinstance(raw, (bytes, str)):
            raise ValueError('Malformed AWS S3 response')
        try:
            value = json.loads(raw, object_pairs_hook=self._unique)
        except (TypeError, ValueError, UnicodeDecodeError):
            raise ValueError('Malformed AWS S3 response') from None
        if not isinstance(value, dict):
            raise ValueError('Malformed AWS S3 response')
        return value

    @staticmethod
    def _unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate JSON field')
            result[key] = value
        return result

    def get_bucket_versioning(self, **kwargs):
        return self._json(self._base('get-bucket-versioning', kwargs))

    def get_bucket_acl(self, **kwargs):
        return self._json(self._base('get-bucket-acl', kwargs))

    def get_bucket_location(self, **kwargs):
        return self._json(self._base('get-bucket-location', kwargs))

    def get_bucket_encryption(self, **kwargs):
        return self._json(self._base('get-bucket-encryption', kwargs))

    def get_public_access_block(self, **kwargs):
        return self._json(self._base('get-public-access-block', kwargs))

    def get_bucket_policy(self, **kwargs):
        return self._json(self._base('get-bucket-policy', kwargs))

    def list_object_versions(self, **kwargs):
        # Raw page: the CLI paginator drops IsTruncated, which the store requires.
        args = self._base('list-object-versions', kwargs) + ['--no-paginate']
        mapping = {'Prefix': 'prefix', 'KeyMarker': 'key-marker', 'VersionIdMarker': 'version-id-marker'}
        for key, option in mapping.items():
            if key in kwargs:
                value = kwargs[key]
                if not isinstance(value, str) or not value:
                    raise ValueError('Invalid S3 pagination argument')
                args += ['--' + option, value]
        return self._json(args)

    def put_object(self, **kwargs):
        args = self._base('put-object', kwargs)
        key, body = kwargs.get('Key'), kwargs.get('Body')
        if not isinstance(key, str) or not key or not isinstance(body, bytes):
            raise ValueError('S3 object key and bytes body are required')
        if 'IfMatch' in kwargs and 'IfNoneMatch' in kwargs:
            raise ValueError('Use one S3 write condition, not both')
        if 'IfMatch' in kwargs:
            if not isinstance(kwargs['IfMatch'], str) or not kwargs['IfMatch']:
                raise ValueError('Invalid S3 If-Match value')
            condition = ['--if-match', kwargs['IfMatch']]
        else:
            if kwargs.get('IfNoneMatch', '*') != '*':
                raise ValueError('Unsupported S3 write condition')
            condition = ['--if-none-match', '*']
        args += ['--key', key, '--body', '-', *condition]
        content_type = kwargs.get('ContentType')
        if content_type not in ('application/json', 'application/octet-stream'):
            raise ValueError('Unsupported S3 content type')
        args += ['--content-type', content_type]
        if kwargs.get('ServerSideEncryption') != 'aws:kms' or not isinstance(kwargs.get('SSEKMSKeyId'), str):
            raise ValueError('S3 KMS encryption parameters are required')
        args += ['--server-side-encryption', 'aws:kms', '--ssekms-key-id', kwargs['SSEKMSKeyId']]
        # AWS CLI does not accept stdin as the put-object --body path. Use a
        # private regular file, with no content or CLI diagnostics in errors.
        with tempfile.TemporaryDirectory(prefix='chain-store-') as directory:
            path = Path(directory) / 'object'
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(body)
            args[args.index('--body') + 1] = str(path)  # streaming blob: plain path, fileb:// is rejected
            return self._json(args)

    def get_object(self, **kwargs):
        args = self._base('get-object', kwargs)
        key = kwargs.get('Key')
        if not isinstance(key, str) or not key:
            raise ValueError('S3 object key is required')
        args += ['--key', key]
        version_id = kwargs.get('VersionId')
        if version_id is not None:
            if not isinstance(version_id, str) or not version_id:
                raise ValueError('Invalid S3 version ID')
            args += ['--version-id', version_id]
        directory = tempfile.TemporaryDirectory(prefix='chain-store-')
        path = Path(directory.name) / 'object'
        # CLI writes bytes to this path and prints response metadata as JSON.
        args.append(str(path))
        try:
            metadata = self._json(args)
            stream = path.open('rb')
            return {**metadata, 'Body': _ObjectBody(directory, stream)}
        except Exception:
            directory.cleanup()
            raise

    def head_object(self, **kwargs):
        """Read object metadata without downloading its body."""
        args = self._base('head-object', kwargs)
        key = kwargs.get('Key')
        if not isinstance(key, str) or not key:
            raise ValueError('S3 object key is required')
        args += ['--key', key]
        version_id = kwargs.get('VersionId')
        if version_id is not None:
            if not isinstance(version_id, str) or not version_id:
                raise ValueError('Invalid S3 version ID')
            args += ['--version-id', version_id]
        return self._json(args)

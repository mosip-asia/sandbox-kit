"""Atomic single-use S3 execution claims, not authorization or plan validation.

The caller must validate the initial authorization, caller identity, chain guard,
plan, state and review independently immediately before claiming. The bucket must
have a separately enforced policy preventing deletion/delete markers, versioning
suspension and unconditional overwrite for all relevant principals. Versioning,
version listing and conditional writes alone cannot prevent an authorized external
principal from racing a delete marker. There is no workflow integration here.
"""
import datetime as dt
import hashlib
import json
import re


class ExecutionRecordError(ValueError):
    pass


FIELDS = {'authorization_id', 'environment', 'generation', 'stage', 'action', 'attempt',
          'commit', 'review_sha256', 'plan_sha256', 'expires_at'}
TOKEN = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\Z')
SHA256 = re.compile(r'[0-9a-f]{64}\Z')
COMMIT = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')
MAX_ATTEMPT = 100          # the same bound as the evidence prefix (chain_stage_interface): attempt numbers include attempts that never reached the apply
ARN = re.compile(r'arn:(?:aws|aws-us-gov|aws-cn):kms:[a-z0-9-]+:[0-9]{12}:key/[a-zA-Z0-9-]+\Z')


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def _time(value):
    if not isinstance(value, str) or not value.endswith('Z'):
        raise ExecutionRecordError('Invalid execution record')
    try:
        return dt.datetime.fromisoformat(value[:-1] + '+00:00')
    except ValueError:
        raise ExecutionRecordError('Invalid execution record') from None


def validate(record, expected, now):
    """Require exact expected values and a currently valid record.

    The caller supplies trusted expected values and the earlier of the review and
    initial authorization expiries. This does not authenticate either document.
    Attempt 1 denotes the initial attempt. A recovery pass is a later attempt that
    reached the apply; attempts that never did (a review that was never planned, a
    refused plan) also take numbers, so the attempt is bounded only by MAX_ATTEMPT.
    The recovery passes the chain used are counted from durable chain state by the
    gate (chain_gate.applied_before), not read from this number.
    """
    if not isinstance(record, dict) or set(record) != FIELDS or not isinstance(expected, dict) or record != expected:
        raise ExecutionRecordError('Invalid execution record')
    if any(not isinstance(record[k], str) or not TOKEN.fullmatch(record[k]) for k in
           ('authorization_id', 'environment', 'generation', 'stage', 'action')):
        raise ExecutionRecordError('Invalid execution record')
    if (type(record['attempt']) is not int or not 1 <= record['attempt'] <= MAX_ATTEMPT or
            not isinstance(record['commit'], str) or not COMMIT.fullmatch(record['commit']) or
            any(not isinstance(record[k], str) or not SHA256.fullmatch(record[k]) for k in ('review_sha256', 'plan_sha256'))):
        raise ExecutionRecordError('Invalid execution record')
    if not isinstance(now, dt.datetime) or now.tzinfo is None or now.utcoffset() is None or now >= _time(record['expires_at']):
        raise ExecutionRecordError('Expired or invalid execution record')


def claim_key(record):
    """Use the attempt identity only, so replanning cannot reuse an attempt."""
    identity = {name: record[name] for name in ('authorization_id', 'environment', 'generation', 'stage', 'action', 'attempt')}
    return hashlib.sha256(_canonical(identity)).hexdigest()


class S3ExecutionClaims:
    def __init__(self, client, bucket, account, kms_key_arn, prefix):
        if (not isinstance(bucket, str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', bucket) or
                not isinstance(account, str) or not re.fullmatch(r'[0-9]{12}', account) or
                not isinstance(kms_key_arn, str) or not ARN.fullmatch(kms_key_arn) or
                kms_key_arn.split(':')[4] != account or not isinstance(prefix, str) or
                not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9/_-]{0,200}', prefix) or
                any(part in ('', '.', '..') for part in prefix.split('/'))):
            raise ExecutionRecordError('Invalid claim storage configuration')
        self.client, self.bucket, self.account = client, bucket, account
        self.kms_key_arn, self.prefix = kms_key_arn, prefix

    def claim(self, record, expected, clock, *, storage_protection_verified):
        """Create once or raise. A failed/ambiguous write must never trigger apply.

        `storage_protection_verified` attests that independently enforced bucket
        controls deny deletion, delete markers, suspension and unconditional
        overwrite throughout the claim lifetime. This function cannot verify IAM or
        prevent an administrator changing that policy. The caller must revalidate
        those controls and use trusted expected values before every invocation.
        """
        if storage_protection_verified is not True:
            raise ExecutionRecordError('Protected claim storage is required')
        if not callable(clock):
            raise ExecutionRecordError('Trusted clock required')
        validate(record, expected, clock())
        request = {'Bucket': self.bucket, 'ExpectedBucketOwner': self.account}
        if self.client.get_bucket_versioning(**request).get('Status') != 'Enabled':
            raise ExecutionRecordError('Enabled bucket versioning is required')
        key = self.prefix + '/' + claim_key(record) + '.json'
        markers = {}
        while True:
            page = self.client.list_object_versions(**request, Prefix=key, **markers)
            if any(item.get('Key') == key for item in page.get('Versions', []) + page.get('DeleteMarkers', [])):
                raise ExecutionRecordError('Execution attempt already claimed')
            if not page.get('IsTruncated', False):
                break
            next_key, next_version = page.get('NextKeyMarker'), page.get('NextVersionIdMarker')
            if not next_key or not next_version or markers == {'KeyMarker': next_key, 'VersionIdMarker': next_version}:
                raise ExecutionRecordError('Incomplete claim history')
            markers = {'KeyMarker': next_key, 'VersionIdMarker': next_version}
        body = _canonical(record)
        validate(record, expected, clock())
        # If-None-Match is the atomic arbiter for concurrent claimants. Never
        # treat a timeout, 409 or 412 as successful or retry the same attempt.
        response = self.client.put_object(**request, Key=key, Body=body, ContentType='application/json',
                                          IfNoneMatch='*', ServerSideEncryption='aws:kms',
                                          SSEKMSKeyId=self.kms_key_arn)
        version = response.get('VersionId')
        if (not isinstance(version, str) or version in ('', 'null') or
                response.get('ServerSideEncryption') != 'aws:kms' or response.get('SSEKMSKeyId') != self.kms_key_arn):
            raise ExecutionRecordError('Claim result could not be confirmed; reconcile before continuing')
        return {'key': key, 'version_id': version, 'sha256': hashlib.sha256(body).hexdigest()}

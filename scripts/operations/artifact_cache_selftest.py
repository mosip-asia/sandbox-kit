"""Live self-test of the artifact cache's write rules, run from the cache workflow with the environment role.

It exercises the real AWS CLI and the deployed bucket policy on one scratch key under `environments/<env>/cache/selftest/<run>/`,
which the cache listing never reads. Each step records only a fixed outcome word or the bare AWS error code, never a key, URL or
message. The store allows no deletion, so the scratch key keeps its (few, tiny) versions: that is the whole footprint.

Expected, in order: create succeeds; a second create is refused (PreconditionFailed); an If-Match write over the current ETag
succeeds and changes the ETag; an If-Match write over the old ETag is refused; an unconditional write and a delete are each refused
by the service with AccessDenied (a client-side parameter error does not count); reading a key that was never written fails; an If-Match write to a key that does not exist is refused.
"""
import os
import re
import tempfile

PROBE = 'environments/%s/cache/selftest/%s/probe'
CONFLICT = ('PreconditionFailed', 'ConditionalRequestConflict', '412', '409')


class SelfTestFailure(Exception):
    """A step did not behave as the cache design assumes. `step` is a fixed word."""
    def __init__(self, step):
        super().__init__('self-test step failed: ' + step)
        self.step = step


def _code(call):
    """None if the call succeeded, otherwise the bare error code."""
    try:
        call()
    except Exception as exc:
        return str(getattr(exc, 'code', None) or 'Unknown')
    return None


def run(client, bucket, account, kms, environment, run_id, *, cli_version=None):
    if not re.fullmatch(r'[0-9]{1,20}(-[0-9]{1,3})?', run_id or ''):
        raise ValueError('A numeric run identifier is required')
    args = {'Bucket': bucket, 'ExpectedBucketOwner': account}
    key, absent = PROBE % (environment, run_id), PROBE % (environment, run_id + '-absent')
    one, two = b'artifact-cache-selftest-v1 ' + run_id.encode(), b'artifact-cache-selftest-v2 ' + run_id.encode()
    write = lambda body, **cond: client.put_object(**args, Key=key, Body=body, ContentType='application/octet-stream',
                                                    ServerSideEncryption='aws:kms', SSEKMSKeyId=kms, **cond)
    seen = {'aws_cli': cli_version}

    def expect(step, outcome, wanted):
        seen[step] = outcome
        if not wanted(outcome):
            raise SelfTestFailure(step)

    expect('create', _code(lambda: write(one, IfNoneMatch='*')), lambda c: c is None)
    first = client.get_object(**args, Key=key)
    etag1 = first['ETag']
    first['Body'].close()
    expect('create_again', _code(lambda: write(one, IfNoneMatch='*')), lambda c: c in CONFLICT)
    expect('replace_over_current_etag', _code(lambda: write(two, IfMatch=etag1)), lambda c: c is None)
    second = client.get_object(**args, Key=key)
    body, etag2 = second['Body'].read(), second['ETag']
    second['Body'].close()
    seen['replaced_bytes_read_back'] = body == two
    seen['etag_changed'] = etag2 != etag1
    if body != two or etag2 == etag1:
        raise SelfTestFailure('read_back')
    expect('replace_over_stale_etag', _code(lambda: write(one, IfMatch=etag1)), lambda c: c in CONFLICT)
    # These two must be refused by the service, so only a real AccessDenied counts: a client-side parameter error never reached the policy.
    with tempfile.TemporaryDirectory(prefix='cache-selftest-') as directory:
        body_path = os.path.join(directory, 'body')
        with open(body_path, 'wb') as stream:
            stream.write(one)
        unconditional = ['s3api', 'put-object', '--bucket', bucket, '--expected-bucket-owner', account, '--key', key, '--body', body_path,
                         '--content-type', 'application/octet-stream', '--server-side-encryption', 'aws:kms', '--ssekms-key-id', kms]
        expect('unconditional_write', _code(lambda: client._invoke(unconditional)), lambda c: c == 'AccessDenied')
    delete = ['s3api', 'delete-object', '--bucket', bucket, '--expected-bucket-owner', account, '--key', key]
    expect('delete', _code(lambda: client._invoke(delete)), lambda c: c == 'AccessDenied')
    seen['read_missing_key'] = _code(lambda: client.get_object(**args, Key=absent)) or 'Succeeded'
    if seen['read_missing_key'] == 'Succeeded':
        raise SelfTestFailure('read_missing_key')
    expect('replace_missing_key', _code(lambda: client.put_object(**args, Key=absent, Body=one, ContentType='application/octet-stream',
                                                                  ServerSideEncryption='aws:kms', SSEKMSKeyId=kms, IfMatch=etag1)),
           lambda c: c is not None)
    listing = client.list_object_versions(**args, Prefix='environments/%s/cache/selftest/%s/' % (environment, run_id))
    seen['versions_listed'] = len(listing.get('Versions', []))
    seen['listing_complete'] = listing.get('IsTruncated') is False
    if seen['versions_listed'] != 2 or not seen['listing_complete']:
        raise SelfTestFailure('listing')
    return seen

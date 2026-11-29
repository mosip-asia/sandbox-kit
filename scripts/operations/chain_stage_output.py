#!/usr/bin/env python3
"""Retain a stage action's named output files in the chain's encrypted evidence, each written once.

Later stages read these (for example the host inventory the capacity apply produces) from the store, never from a
runner that no longer exists. Files are uploaded with SSE-KMS under the chain's evidence key for the stage, action
and attempt, and a manifest of their digests is written last. Only names and digests are printed.
"""
import argparse
import datetime
import hashlib
import json
import os
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_stage_interface
import kit_environments as ke

MAX_BYTES = 1024 * 1024 * 1024


def _safe(name):
    """A relative path of plain components, no traversal and no hidden parts."""
    parts = name.split('/')
    return bool(name) and not name.startswith('/') and all(p and not p.startswith('.') and p not in ('.', '..') for p in parts)


class OutputFailure(Exception):
    """Carries only a fixed phase label. `detail` is a fixed-vocabulary reason that names the file (a name the caller chose) and
    numbers, never file content, so the cause of a failure at `inputs` can be told apart without a second run."""
    detail = None


def _label(name):
    """A caller-chosen file name as a bounded plain label: the last path component only, plain characters only, so a detail can never
    carry a directory path or anything but a short plain name."""
    return ''.join(c if c.isascii() and (c.isalnum() or c in '_.-') else '?' for c in str(name).rsplit('/', 1)[-1])[:80]


class _Input(Exception):
    def __init__(self, detail):
        super().__init__(detail)
        self.detail = detail


def retain(environment, chain_id, stage, action, attempt, work, names, *, store):
    phase = 'inputs'
    try:
        if not names or len(set(names)) != len(names) or any(not _safe(n) for n in names):
            raise _Input('file_names_not_distinct_and_safe')
        work = Path(work)
        raw = {}
        for name in names:
            try:
                data = (work / name).read_bytes()
            except OSError as error:
                raise _Input('file_unreadable:%s:%s' % (_label(name), _label(type(error).__name__))) from None
            if not data:
                raise _Input('file_empty:%s' % _label(name))
            if len(data) > MAX_BYTES:
                raise _Input('file_too_large:%s:%d_bytes_over_the_%d_limit' % (_label(name), len(data), MAX_BYTES))
            raw[name] = data
        prefix = chain_stage_interface.evidence_prefix(environment, chain_id, stage, action, attempt)
        manifest = {'schema': 1, 'chain_id': chain_id, 'stage': stage, 'action': action, 'attempt': attempt,
                    'files': {n: {'sha256': hashlib.sha256(d).hexdigest(), 'bytes': len(d)} for n, d in sorted(raw.items())}}
        phase = 'upload'
        args = {'Bucket': store.bucket, 'ExpectedBucketOwner': store.account_id}
        body = (json.dumps(manifest, sort_keys=True) + '\n').encode()
        for name, data in list(raw.items()) + [('output-evidence.json', body)]:
            store.client.put_object(**args, Key=prefix + name, Body=data, ContentType='application/octet-stream',
                                    IfNoneMatch='*', ServerSideEncryption='aws:kms', SSEKMSKeyId=store.kms_key_arn)
            phase = 'metadata_head'
            metadata = store.client.head_object(**args, Key=prefix + name)
            if (metadata.get('ContentLength') != len(data) or metadata.get('ServerSideEncryption') != 'aws:kms' or
                    metadata.get('SSEKMSKeyId') != store.kms_key_arn or
                    not isinstance(metadata.get('ETag'), str) or not metadata.get('ETag') or
                    not isinstance(metadata.get('VersionId'), str) or metadata.get('VersionId') in ('', 'null')):
                raise ValueError('Retained output metadata could not be verified')
            phase = 'upload'
        return {'evidence_prefix': prefix, 'files': manifest['files'],
                'store_bucket': store.bucket, 'store_region': getattr(store.client, 'region', None),
                'metadata_head_verified': len(raw) + 1}
    except Exception as error:
        failure = OutputFailure(phase)
        failure.detail = error.detail if isinstance(error, _Input) else _label(type(error).__name__)
        raise failure from None


def read(environment, chain_id, stage, action, attempt, name, *, store):
    """Fetch one retained output and verify it against the manifest before returning its bytes."""
    prefix = chain_stage_interface.evidence_prefix(environment, chain_id, stage, action, attempt)
    args = {'Bucket': store.bucket, 'ExpectedBucketOwner': store.account_id}

    def get(key):
        stream = store.client.get_object(**args, Key=key)['Body']
        try:
            return stream.read(MAX_BYTES + 1)
        finally:
            if hasattr(stream, 'close'):
                stream.close()
    manifest = json.loads(get(prefix + 'output-evidence.json'))
    data = get(prefix + name)
    entry = manifest['files'][name]
    if hashlib.sha256(data).hexdigest() != entry['sha256'] or len(data) != entry['bytes']:
        raise ValueError('Retained output differs from its manifest')
    return data


def object_time(value):
    """An object's LastModified as a datetime. boto returns a datetime; the AWS CLI adapter the chains use (ChainStoreAwsCli) returns the CLI's JSON, where it is a
    string, ISO 8601 (`2026-11-23T08:00:12+00:00`, or `Z`) or RFC 822 (`Mon, 23 Nov 2026 08:00:12 GMT`). Chain 45151836190's MOSIP review failed on `.tzinfo` of that
    string. Anything else is refused, and a string without a zone is returned zoneless so the caller's zone check refuses it."""
    if isinstance(value, datetime.datetime):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return datetime.datetime.fromisoformat(text.replace('Z', '+00:00'))
        except ValueError:
            pass
        try:
            import email.utils
            return email.utils.parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            pass
    raise ValueError('The retained output time is not readable')


def modified(environment, chain_id, stage, action, attempt, name, *, store):
    """When a retained output was written (the object's LastModified, UTC), for recipes that need a finished-at time."""
    prefix = chain_stage_interface.evidence_prefix(environment, chain_id, stage, action, attempt)
    if not _safe(name):
        raise ValueError('A safe relative file name is required')
    stamp = object_time(store.client.head_object(Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Key=prefix + name)['LastModified'])
    if stamp.tzinfo is None:
        raise ValueError('The retained output time carries no zone')
    return stamp.astimezone(datetime.timezone.utc)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--stage', required=True)
    parser.add_argument('--action', required=True)
    parser.add_argument('--attempt', type=int, required=True)
    parser.add_argument('--work', type=Path)
    parser.add_argument('--file', action='append', required=True)
    parser.add_argument('--read-output', type=Path, help='Write the verified retained file here instead of retaining it')
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        store = dispatch.authorization_store(args.environment, ke.load())
        if args.read_output:
            if len(args.file) != 1:
                raise ValueError('A read requires exactly one file')
            data = read(args.environment, args.chain_id, args.stage, args.action, args.attempt, args.file[0], store=store)
            args.read_output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            args.read_output.write_bytes(data)
            args.read_output.chmod(0o600)
            result = {'chain_id': args.chain_id, 'stage': args.stage, 'action': args.action,
                      'attempt': args.attempt, 'file': args.file[0], 'sha256': hashlib.sha256(data).hexdigest(),
                      'bytes': len(data), 'read_back': True}
        else:
            if args.work is None:
                raise ValueError('An output work directory is required')
            result = retain(args.environment, args.chain_id, args.stage, args.action, args.attempt, args.work, args.file, store=store)
    except OutputFailure as failure:
        parser.error('Stage output retention failed closed at ' + str(failure) + (' (' + failure.detail + ')' if failure.detail else ''))
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()

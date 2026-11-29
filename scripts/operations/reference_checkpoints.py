"""Hash-bound private bootstrap checkpoint bundles and restore.

This module never contacts a cloud service. The controller must retain immutable
bundle bytes in protected durable storage and independently review their digest
and source binding before restoring them on another runner.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile

from reference_initialization import run_initialization
from reference_runtime import read_bound

MAX_BYTES = 8 * 1024 * 1024


def _sha(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None


def _guard(binding):
    if set(binding) != {'environment', 'operation_id', 'source_sha256', 'lock_sha256'}:
        raise ValueError('Complete independent checkpoint source/run binding required')
    environment = binding['environment']
    if not isinstance(environment, str) or not re.fullmatch('[a-z][a-z0-9-]{0,38}[a-z0-9]', environment) or environment == 'shared':
        raise ValueError('Ordinary environment identity required')
    if not isinstance(binding['operation_id'], str) or not re.fullmatch('[a-zA-Z0-9-]{1,100}', binding['operation_id']):
        raise ValueError('Explicit checkpoint operation identity required')
    if not _sha(binding['source_sha256']) or not _sha(binding['lock_sha256']):
        raise ValueError('Checkpoint source and lock digests required')
    if os.environ.get('KIT_OPERATION_GUARD') != 'environment/' + environment:
        raise ValueError('Checkpoint requires the live environment operation guard')


def _private_directory(path):
    path = Path(path).absolute()
    if any(p.is_symlink() for p in (path, *path.parents)) or not path.is_dir() or path.stat().st_mode & 0o077:
        raise ValueError('Canonical private checkpoint directory required')
    return path


def _expectations(expected):
    if not isinstance(expected, dict) or not 1 <= len(expected) <= 128:
        raise ValueError('Complete independently reviewed receipt inventory required')
    for name, row in expected.items():
        if not re.fullmatch('[a-z][a-z0-9-]{0,99}\.json', name) or set(row) != {'version', 'inputs_sha256'}:
            raise ValueError('Receipt names must be plain JSON filenames with exact bindings')
        if not isinstance(row['version'], str) or not row['version'].strip() or not _sha(row['inputs_sha256']):
            raise ValueError('Every receipt requires an independent version/input digest')


def _receipt(raw, binding, expected):
    value = json.loads(raw)
    if not isinstance(value, dict) or value.get('binding') != {'environment': binding['environment'], **expected}:
        raise ValueError('Receipt differs from reviewed environment/version/inputs')
    status = value.get('status')
    keys = {'binding', 'status', 'report_sha256'} if status == 'verified' else {'binding', 'status'}
    if status not in ('started', 'verified') or set(value) != keys:
        raise ValueError('Unknown or incomplete receipt state')
    if status == 'verified' and not _sha(value['report_sha256']):
        raise ValueError('Verified receipt requires the collected report digest')


def bundle(root, binding, expected):
    """Return canonical bundle bytes, preserving incomplete receipts as incomplete."""
    _guard(binding); _expectations(expected)
    root = _private_directory(root)
    if {p.name for p in root.glob('*.json')} != set(expected):
        raise ValueError('Checkpoint directory differs from reviewed receipt inventory')
    rows = {}
    total = 0
    for name, review in sorted(expected.items()):
        path = root / name
        if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077 or path.stat().st_size > MAX_BYTES:
            raise ValueError('Receipt must be a bounded private regular file')
        raw = path.read_bytes(); total += len(raw)
        if total > MAX_BYTES:
            raise ValueError('Checkpoint receipts exceed the aggregate size bound')
        _receipt(raw, binding, review)
        rows[name] = {'sha256': hashlib.sha256(raw).hexdigest(), 'content': base64.b64encode(raw).decode('ascii')}
    raw = json.dumps({'schema_version': 1, 'binding': binding, 'receipts': rows}, sort_keys=True, separators=(',', ':')).encode()
    if len(raw) > MAX_BYTES:
        raise ValueError('Checkpoint bundle exceeds its reviewed size bound')
    return raw


def restore(path, reviewed_sha256, destination, binding, expected):
    """Restore only an exact reviewed bundle into a fresh private directory."""
    _guard(binding); _expectations(expected)
    path = Path(path)
    if path.stat().st_size > MAX_BYTES:
        raise ValueError('Checkpoint bundle exceeds its reviewed size bound')
    raw = read_bound(path, reviewed_sha256)
    value = json.loads(raw)
    if not isinstance(value, dict) or set(value) != {'schema_version', 'binding', 'receipts'} or value['schema_version'] != 1 or value['binding'] != binding:
        raise ValueError('Checkpoint bundle differs from reviewed source/run binding')
    if set(value['receipts']) != set(expected):
        raise ValueError('Checkpoint receipt inventory is incomplete or unexpected')
    decoded = {}
    for name, row in value['receipts'].items():
        if set(row) != {'sha256', 'content'} or not _sha(row['sha256']):
            raise ValueError('Exact receipt content and digest required')
        data = base64.b64decode(row['content'], validate=True)
        if hashlib.sha256(data).hexdigest() != row['sha256']:
            raise ValueError('Checkpoint receipt bytes changed')
        _receipt(data, binding, expected[name]); decoded[name] = data
    destination = Path(destination).absolute()
    parent = _private_directory(destination.parent)
    if destination.exists() or destination.is_symlink():
        raise ValueError('Restore must use a fresh destination; never overwrite checkpoints')
    staging = Path(tempfile.mkdtemp(prefix='.restore-', dir=parent))
    try:
        for name, data in decoded.items():
            with open(staging / name, 'xb', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
                stream.write(data); stream.flush(); os.fsync(stream.fileno())
        _sync_directory(staging)
        os.rename(staging, destination)
        _sync_directory(parent)
    finally:
        if staging.exists(): shutil.rmtree(staging)
    return {'receipts_restored': len(decoded), 'bundle_sha256': reviewed_sha256, 'runtime_accepted': False}


def _sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _publish(publish):
    result = publish()
    if not isinstance(result, dict) or set(result) != {'sha256', 'reference'} or not _sha(result['sha256']) or not isinstance(result['reference'], str) or not result['reference'].strip():
        raise ValueError('Checkpoint publication must return an explicit content digest and retained reference')
    return result


def run_checkpointed_initialization(receipt, environment, version, inputs_sha256, prove_fresh, initialize, verify, publish):
    """Publish the started receipt before mutation and verified receipt afterwards.

    The publisher owns encrypted immutable storage, independent receipt inventory,
    exact version retention and its storage receipts. A callback return alone is
    not evidence that a remote checkpoint survives runner loss.
    """
    if not callable(publish):
        raise ValueError('Explicit checkpoint publisher required')
    def initialize_once():
        _publish(publish)  # Failure leaves a started receipt and prevents mutation.
        initialize()
    result = run_initialization(receipt, environment, version, inputs_sha256, prove_fresh, initialize_once, verify)
    result['checkpoint'] = _publish(publish)
    return result

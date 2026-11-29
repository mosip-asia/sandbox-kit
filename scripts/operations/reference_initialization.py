"""One-shot bootstrap receipts prevent destructive initialization on safe retry.

Receipts must be restored from protected durable checkpoints before another
runner proceeds. Missing receipts never authorize rerunning an existing database;
the caller must independently prove the destination is fresh. A crash leaves an
incomplete receipt requiring explicit reconciliation rather than automatic retry.
"""
import hashlib
import json
import os
from pathlib import Path
import re


def run_initialization(receipt, environment, version, inputs_sha256, prove_fresh, initialize, verify, immutable_report=False):
    if os.environ.get('KIT_OPERATION_GUARD') != 'environment/' + environment:
        raise ValueError('Initialization requires the live environment operation guard')
    if not isinstance(version, str) or not version.strip() or not re.fullmatch('[0-9a-f]{64}', inputs_sha256):
        raise ValueError('Reviewed version and exact input digest required')
    receipt = Path(receipt).absolute()
    if any(p.is_symlink() for p in (receipt, *receipt.parents)) or not receipt.parent.is_dir() or receipt.parent.stat().st_mode & 0o077:
        raise ValueError('Protected initialization checkpoint directory required')
    binding = {'environment': environment, 'version': version, 'inputs_sha256': inputs_sha256}
    if receipt.exists():
        if receipt.stat().st_mode & 0o077 or not receipt.is_file():
            raise ValueError('Initialization checkpoint must be a private regular file')
        prior = json.loads(receipt.read_bytes())
        if prior.get('binding') != binding or prior.get('status') != 'verified':
            raise ValueError('Changed or incomplete initialization requires explicit reconciliation')
        # A retained receipt is not evidence that the live database is healthy.
        # Always re-read actual outcomes; never recreate initialized data here.
        raw = verify()
        _verify(raw, version)
        if immutable_report and prior.get('report_sha256') != hashlib.sha256(raw).hexdigest():
            raise ValueError('Previously verified initialization outcome changed; explicit reconciliation required')
        return {'initialized': False, 'reconciled': True, 'report_sha256': hashlib.sha256(raw).hexdigest()}
    if prove_fresh() is not True:
        raise ValueError('Independent fresh-destination assertion required before initialization')
    # Exclusive and fsynced before executing the destructive upstream bootstrap.
    with open(receipt, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
        json.dump({'binding': binding, 'status': 'started'}, stream)
        stream.flush(); os.fsync(stream.fileno())
    initialize()
    raw = verify()
    _verify(raw, version)
    temporary = receipt.with_name(receipt.name + '.verified')
    with open(temporary, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
        json.dump({'binding': binding, 'status': 'verified', 'report_sha256': hashlib.sha256(raw).hexdigest()}, stream)
        stream.flush(); os.fsync(stream.fileno())
    os.replace(temporary, receipt)
    return {'initialized': True, 'reconciled': False, 'report_sha256': hashlib.sha256(raw).hexdigest()}


def _verify(raw, version):
    if not isinstance(raw, bytes):
        raise ValueError('Initialization verifier must return collected report bytes')
    value = json.loads(raw)
    if value.get('status') != 'verified' or value.get('applied_version') != version:
        raise ValueError('Actual initialization outcome differs from independent reviewed version')

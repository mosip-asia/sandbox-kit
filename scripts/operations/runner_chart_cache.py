"""Fetch one locked Helm chart from a trusted S3 location, not the full cache.

The caller supplies the trusted lock bytes and S3 bucket/key mapping from an
independently authenticated manifest. This helper reads S3 only, verifies bytes
and chart inventory locally, then installs a new content-addressed file atomically.
It does not verify manifest provenance or authorize a deployment.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from collect_upstream_charts import archive_inventory

MAX_CHART_BYTES = 1024 * 1024 * 1024


def fetch_chart(client, bucket, key, account, lock_bytes, chart_sha256, destination):
    """Fetch and verify one unique lock entry; fail if the local target exists."""
    if (not isinstance(bucket, str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', bucket) or
            not isinstance(account, str) or not re.fullmatch(r'[0-9]{12}', account) or
            not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9_./-]{1,1024}', key) or
            any(p in ('', '.', '..') for p in key.split('/')) or
            not isinstance(chart_sha256, str) or not re.fullmatch(r'[0-9a-f]{64}', chart_sha256)):
        raise ValueError('Invalid chart cache request')
    lock = json.loads(lock_bytes)
    matches = [row for row in lock['charts'] if row.get('sha256') == chart_sha256]
    if len(matches) != 1:
        raise ValueError('One exact chart lock entry is required')
    row = matches[0]
    if (row.get('status') != 'package_verified' or row.get('cache_filename') != chart_sha256 + '.tgz' or
            type(row.get('bytes')) is not int or not 0 < row['bytes'] <= MAX_CHART_BYTES or
            not isinstance(row.get('inventory'), dict) or
            (row.get('repository') and row.get('index_digest_sha256') != chart_sha256)):
        raise ValueError('Invalid locked chart entry')
    directory = Path(destination).absolute()
    if not directory.is_dir() or any(path.is_symlink() for path in (directory, *directory.parents)):
        raise ValueError('Existing canonical destination directory required')
    target = directory / row['cache_filename']
    if target.exists() or target.is_symlink():
        raise ValueError('Chart destination already exists')
    response = client.get_object(Bucket=bucket, Key=key, ExpectedBucketOwner=account)
    body = response['Body']
    try:
        if response.get('ContentLength') != row['bytes']:
            raise ValueError('Chart object size differs from lock')
        data = body.read(row['bytes'] + 1)
        if (not isinstance(data, bytes) or len(data) != row['bytes'] or
                hashlib.sha256(data).hexdigest() != chart_sha256 or archive_inventory(data) != row['inventory']):
            raise ValueError('Chart bytes or inventory differ from lock')
    finally:
        body.close()
    # A same-directory temporary file and hard link install without replacing an
    # existing path. Even racing installations cannot overwrite each other.
    fd, name = tempfile.mkstemp(prefix='.chart-', dir=directory)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(name, target, follow_symlinks=False)
    finally:
        os.unlink(name)
    return target

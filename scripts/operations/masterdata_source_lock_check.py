#!/usr/bin/env python3
"""Check required masterdata tools and pinned upstream host templates before start."""
import hashlib
import json
from pathlib import Path

from masterdata_cache_binding import TOOLS


KIT = Path(__file__).resolve().parents[2]


def check(kit=KIT):
    """Check that the cache binding's generator tools are present and readable."""
    kit = Path(kit)
    missing = []
    for name in TOOLS:
        try:
            (kit / name).read_bytes()
        except OSError:
            missing.append(name)
    if missing:
        raise ValueError('Masterdata generator tools are missing or unreadable: ' + ', '.join(missing))
    return len(TOOLS)


def check_host_sources(kit=KIT, lock_path=None):
    """Check the pinned host manifest and every template it names before provisioning."""
    kit = Path(kit)
    lock_path = Path(lock_path) if lock_path else kit / 'upstream-lock.json'
    binding = json.loads(lock_path.read_bytes())['reference_host_bootstrap']
    for name, key in (('terraform/upstream/infra-foundation/source-manifest.json', 'source_manifest_sha256'),):
        try:
            actual = hashlib.sha256((kit / name).read_bytes()).hexdigest()
        except OSError:
            raise ValueError('Host bootstrap source missing: ' + name) from None
        if actual != binding.get(key):
            raise ValueError('Host bootstrap source differs from the lock: ' + name)
    from reference_host import sources
    sources(kit / 'terraform/upstream/infra-foundation')
    return 1


def main():
    count = check()
    host_count = check_host_sources()
    print('Masterdata generator tools are present (%d files).' % count)
    print('Host bootstrap source digests match the lock (%d files).' % host_count)


if __name__ == '__main__':
    main()

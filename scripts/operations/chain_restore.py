#!/usr/bin/env python3
"""Restore a stage's sealed review bundle from the chain's encrypted evidence, verifying its digest, for planning."""
import argparse
import hashlib
import os
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_stage_output
import hosts_apply
import kit_environments as ke


def restore(environment, chain_id, stage, attempt, bundle_sha256, bundle_root, review_sha256=None, *, store):
    sealed = chain_stage_output.read(environment, chain_id, stage, 'plan', attempt, 'bundle.tar', store=store)
    if hashlib.sha256(sealed).hexdigest() != bundle_sha256:
        raise ValueError('The retained bundle is not the reviewed one')
    if review_sha256 is not None:
        review = chain_stage_output.read(environment, chain_id, stage, 'plan', attempt, 'stage.json', store=store)
        if hashlib.sha256(review).hexdigest() != review_sha256:
            raise ValueError('The retained review is not the reviewed one')
    Path(bundle_root).mkdir(parents=True, exist_ok=True, mode=0o700)
    hosts_apply.extract(sealed, bundle_root)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--stage', required=True)
    parser.add_argument('--attempt', type=int, required=True)
    parser.add_argument('--bundle-sha256', required=True)
    parser.add_argument('--review-sha256')
    parser.add_argument('--bundle-root', type=Path, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        restore(args.environment, args.chain_id, args.stage, args.attempt, args.bundle_sha256, args.bundle_root,
                args.review_sha256, store=dispatch.authorization_store(args.environment, ke.load()))
    except Exception:
        parser.error('Bundle restore failed closed')
    print('restored %s attempt %d' % (args.stage, args.attempt))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Record the outcome of an apply attempt in the chain state: applied or failed (only legal successors)."""
import argparse
import os
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_state_store
import kit_environments as ke


def mark(environment, chain_id, stage, attempt, status, *, store, state_factory=None):
    if status not in ('applying', 'applied', 'failed', 'verified'):
        raise ValueError('Only applying, applied, failed or verified may be recorded here')
    chain = (state_factory or chain_state_store.ChainStateStore)(
        store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id,
        storage_protection_verifier=store.storage_protection_verifier)
    state, etag, _ = chain.read()
    return chain.transition(etag, chain_id=chain_id, deployment_generation=state['deployment_generation'],
                            revision=state['revision'], stage=stage, attempt=attempt, status=status)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--stage', required=True)
    parser.add_argument('--attempt', type=int, required=True)
    parser.add_argument('--status', required=True, choices=('applying', 'applied', 'failed', 'verified'))
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        mark(args.environment, args.chain_id, args.stage, args.attempt, args.status,
             store=dispatch.authorization_store(args.environment, ke.load()))
    except Exception:
        parser.error('Chain mark failed closed')
    print('recorded %s %s attempt %d %s' % (args.chain_id, args.stage, args.attempt, args.status))


if __name__ == '__main__':
    main()

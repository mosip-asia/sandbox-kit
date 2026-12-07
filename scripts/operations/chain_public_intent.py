#!/usr/bin/env python3
"""Record the operator's newest publication intent: `published` after a verified publication, `withdrawn` after a failed one was removed."""
import argparse
import os
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_state_store
import deployment_lifecycle
import kit_environments as ke


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--intent', choices=('published', 'withdrawn'), default='published')
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        store = dispatch.authorization_store(args.environment, ke.load())
        chain = chain_state_store.ChainStateStore(store.client, store.bucket, store.account_id, store.kms_key_arn, args.environment,
                                                   args.chain_id, storage_protection_verifier=store.storage_protection_verifier)
        deployment_lifecycle.record_public_intent(chain, args.intent)
    except Exception:
        parser.error('Recording the publication intent failed closed')
    print('recorded %s publication intent: %s' % (args.chain_id, args.intent))


if __name__ == '__main__':
    main()

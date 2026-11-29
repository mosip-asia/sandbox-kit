#!/usr/bin/env python3
"""Read the current chain state and ownership guard without mutation."""
import argparse
import json
import os
import re
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_ownership
import chain_state_store
import kit_environments as ke


def read_status(environment, chain_id, *, config=None, store=None, ownership_factory=None,
                state_factory=None):
    """Read a matching current owner and state, returning only safe fields."""
    if not isinstance(chain_id, str) or not re.fullmatch(r'chain-[0-9]{6,20}', chain_id):
        raise ValueError('A valid chain ID is required')
    config = config or ke.load()
    if ke.check(config, only_environment=environment) or environment not in config.get('environments', {}):
        raise ValueError('Invalid registered environment')
    store = store or dispatch.authorization_store(environment, config)
    verifier = {'storage_protection_verifier': store.storage_protection_verifier}
    common = (store.client, store.bucket, store.account_id, store.kms_key_arn, environment)
    owner = (ownership_factory or chain_ownership.ChainOwnership)(*common, **verifier)
    ownership, _ = owner.read()
    state = (state_factory or chain_state_store.ChainStateStore)(*common, chain_id, **verifier)
    record, _, version = state.read()
    if (record['chain_id'] != chain_id or ownership['chain_id'] != chain_id or
            ownership['deployment_generation'] != record['deployment_generation'] or
            ownership['revision'] != record['revision'] or
            ownership['authorization_id'] != chain_id):
        raise ValueError('Current owner and chain state do not match')
    stages = {name: attempts[-1][-1] for name, attempts in sorted(record['stages'].items())}
    return {'environment': environment, 'chain_id': chain_id,
            'deployment_generation': record['deployment_generation'], 'revision': record['revision'],
            'state_version': version, 'sequence': record['sequence'],
            'ownership': 'released' if ownership.get('status') == 'released' else 'held',
            'stages': stages}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        result = read_status(args.environment, args.chain_id)
    except Exception as exc:
        parser.error('Chain status failed closed (' + type(exc).__name__ + ')')
    output = ('## Chain status\n\n'
              '| Field | Value |\n| --- | --- |\n' +
              '| Environment | ' + result['environment'] + ' |\n' +
              '| Chain | ' + result['chain_id'] + ' |\n' +
              '| Deployment generation | ' + result['deployment_generation'] + ' |\n' +
              '| Revision | `' + result['revision'] + '` |\n' +
              '| Ownership | ' + result['ownership'] + ' |\n' +
              '| State sequence | ' + str(result['sequence']) + ' |\n')
    output += '\n| Stage | Latest state |\n| --- | --- |\n'
    output += ''.join('| ' + stage + ' | ' + status + ' |\n' for stage, status in result['stages'].items())
    print(json.dumps(result, sort_keys=True))
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as stream:
            stream.write(output)
    return 0


if __name__ == '__main__':
    sys.exit(main())

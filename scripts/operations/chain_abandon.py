#!/usr/bin/env python3
"""Reviewed abandon: release the ownership of a chain that never planned or applied anything.

The dispatching actor must be the actor who authorized the chain. No stage attempt may ever have reached `applying`,
so nothing was mutated and nothing needs teardown; planned, authorized, failed and expired attempts are harmless.
A chain that did apply is released only after its teardown attempt reached `verified`, i.e. its survivor audit passed. Release is a conditional overwrite marking the ownership record released;
nothing is deleted. Generated secrets of the abandoned generation stay in the store (deletion is only possible in
a reviewed cleanup window) and are never reused: a new chain gets a new generation.
"""
import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
from chain_execution_record import claim_key
import chain_ownership
import chain_state_store
import kit_environments as ke


class AbandonFailure(Exception):
    """Carries only a fixed phase label."""


def run(environment, chain_id, actions, *, config=None, store=None, state_factory=None, ownership=None, operation=None, now=None):
    phase = 'configuration'
    try:
        config = config or ke.load()
        if environment not in config.get('environments', {}):
            raise ValueError('Unregistered environment')
        if (actions.get('repository') != config['github']['repository'] or
                actions.get('ref') != 'refs/heads/' + config['github']['branch']):
            raise ValueError('Repository or ref differs from the registered configuration')
        store = store or dispatch.authorization_store(environment, config)
        phase = 'authorization_read'
        # The run that created the chain releases under its own authorization; a later destroy under its own fresh teardown authorization.
        record, _, _ = store.read(operation or chain_id)
        if (record.get('id') != (operation or chain_id) or record.get('actor') != actions.get('actor') or
                record.get('actor') != actions.get('triggering_actor')):
            raise ValueError('Only the authorizing actor may abandon this chain')
        if operation is not None and ('teardown' not in record.get('stages', {}) or record.get('commit') != actions.get('sha') or
                                      (now or dt.datetime.now(dt.timezone.utc)) >= dt.datetime.fromisoformat(record['expires_at'].replace('Z', '+00:00'))):
            raise ValueError('The operation authorization does not permit this release')
        phase = 'chain_state'
        common = (store.client, store.bucket, store.account_id, store.kms_key_arn, environment)
        verifier = {'storage_protection_verifier': store.storage_protection_verifier}
        state, _, _ = (state_factory or chain_state_store.ChainStateStore)(*common, chain_id, **verifier).read()
        mutated = [stage for stage, attempts in state['stages'].items()
                   for history in attempts if set(history) & {'applying', 'applied', 'verified'}]
        # A mutation is settled only by a teardown whose survivor audit passed (recorded `verified`); nothing
        # else releases a chain that has applied anything.
        torn_down = any(history[-1] == 'verified' for history in state['stages'].get('teardown', []))
        smoke_attempts = state['stages'].get('public-entry', [])
        if (operation is None and not torn_down and set(state['stages']) == {'public-entry'} and
                record.get('stages') == {'public-entry': ['cleanup', 'deploy', 'plan']} and
                smoke_attempts and smoke_attempts[-1][-1] == 'verified'):
            phase = 'smoke_cleanup_claim'
            identity = {'authorization_id': chain_id, 'environment': environment,
                        'generation': state['deployment_generation'], 'stage': 'public-entry',
                        'action': 'cleanup', 'attempt': len(smoke_attempts)}
            prefix = f'environments/{environment}/execution-claims/'
            key = prefix + claim_key(identity) + '.json'
            claim = store.client.get_object(Bucket=store.bucket, Key=key, ExpectedBucketOwner=store.account_id)
            body = json.loads(claim['Body'].read(16384))
            deploy_key = prefix + claim_key(dict(identity, action='deploy')) + '.json'
            other_claim = store.client.list_object_versions(
                Bucket=store.bucket, Prefix=deploy_key, ExpectedBucketOwner=store.account_id)
            torn_down = (claim.get('ServerSideEncryption') == 'aws:kms' and
                         claim.get('SSEKMSKeyId') == store.kms_key_arn and
                         not other_claim.get('IsTruncated') and
                         not any(row.get('Key') == deploy_key for field in ('Versions', 'DeleteMarkers')
                                 for row in other_claim.get(field, [])) and
                         all(body.get(name) == value for name, value in identity.items()))
        if mutated and not torn_down:
            phase = 'stages_present'
            raise ValueError('A stage attempt started applying and no verified teardown exists')
        phase = 'release'
        guard = ownership or chain_ownership.ChainOwnership(*common, **verifier)
        guard.release(chain_id=chain_id, deployment_generation=state['deployment_generation'],
                      revision=state['revision'], authorization_id=chain_id)
        return {'environment': environment, 'chain_id': chain_id,
                'deployment_generation': state['deployment_generation'], 'status': 'released'}
    except Exception:
        raise AbandonFailure(phase) from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'),
               'actor': env.get('GITHUB_ACTOR'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR'), 'sha': env.get('GITHUB_SHA')}
    try:
        import chain_gate
        result = run(args.environment, args.chain_id, actions, operation=chain_gate.operation_from_environment(env))
    except (AbandonFailure, ValueError) as failure:
        parser.error('Chain abandon failed closed at ' + str(failure))
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()

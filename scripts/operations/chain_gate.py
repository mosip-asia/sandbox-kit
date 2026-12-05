#!/usr/bin/env python3
"""The one gate every mutating stage entry point passes before it touches AWS.

It re-reads the stored initial authorization and the chain state, requires this run's actor and commit to be the
authorized ones, the action to be inside the authorized scope for this stage and recovery count, and the chain to
still own the environment. For a mutating action it also requires a saved plan and a live review, claims the
single-use execution record for exactly this attempt, and moves that attempt `planned` to `authorized`. A failure
at any point refuses the mutation; a claim is never retried. `plan` is validated but claims nothing.
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization
import chain_authorization_dispatch as dispatch
import chain_execution_record
import chain_ownership
import chain_state_store
import dev_continuation
import kit_environments as ke

MUTATING = frozenset({'deploy', 'cleanup', 'recover', 'pause', 'resume', 'teardown', 'delete-data', 'interrupted-resume-test', 'journey'})
REVIEW_LIFETIME = dt.timedelta(hours=48)
# What a later run may do to an existing deployment under its own authorization. Deploying stages stay with the run (and commit) that created the deployment.
LATER_STAGES = frozenset({'pause', 'resume', 'teardown', 'vpn-journey', 'public-entry'})


class GateRefused(Exception):
    """Carries only a fixed phase label, never a message."""


def _stamp(value):
    return value.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def applied_before(attempts, attempt):
    """Recovery passes already used: the earlier attempts of this stage that reached `applying`.

    The limit bounds repeated applies of an expensive stage. An attempt that never reached the apply (a review that was never planned, a plan that was refused, a preflight
    that stopped first) mutated nothing, so it is not a pass; counting it ended a chain that still had its whole budget (chain-45256486141)."""
    return sum(1 for history in attempts[:max(attempt, 1) - 1] if 'applying' in history)


def operation_from_environment(env=None):
    """None for the run that created the chain. A later operation names its own authorization, which must be the one THIS run created."""
    env = os.environ if env is None else env
    value = env.get('KIT_OPERATION_AUTHORIZATION_ID', '')
    if not value:
        return None
    if value != 'chain-' + env.get('GITHUB_RUN_ID', ''):
        raise ValueError('The operation authorization is not this run\'s own')
    if env.get('GITHUB_RUN_ATTEMPT', '1') != '1':
        raise ValueError('A re-run skips the checks the operation was authorized after; dispatch the operation again')
    return value


def authorize(environment, chain_id, stage, action, *, actions, now=None, review_sha256=None, plan_sha256=None,
              review_issued_at=None, config=None, store=None, state_factory=None, ownership=None, claims=None, continuation=None, operation=None):
    """Return the authorized attempt, or raise GateRefused(phase).

    `operation` is None when the run that created the chain acts on it. A later operation (pause, resume, teardown), possibly days afterwards, by another operator and
    at a newer commit, passes the id of its own fresh authorization: that record supplies the actor, commit, scope and expiry, and its attempts are not counted as
    recovery passes of the original run. Ownership, the stage history, the saved plan and the single-use claim are checked exactly as before.

    `continuation` is None for every normal run, and then nothing below differs from before. A development continuation passes
    {'authorization_id': <its own authorization>, 'binding_store': <reads the write-once binding>}: the same checks run under that
    authorization against the held chain `chain_id` (see dev_continuation)."""
    phase = 'configuration'
    try:
        now = now or dt.datetime.now(dt.timezone.utc)
        config = config or ke.load()
        if environment not in config.get('environments', {}):
            raise ValueError('Unregistered environment')
        if (actions.get('repository') != config['github']['repository'] or
                actions.get('ref') != 'refs/heads/' + config['github']['branch']):
            raise ValueError('Repository or ref differs from the registered configuration')
        phase = 'operation'
        if operation is None and continuation is None:
            operation = operation_from_environment()
        if operation is not None and (continuation is not None or stage not in LATER_STAGES or operation == chain_id):
            raise ValueError('Not an operation a later run may perform')
        phase = 'authorization_read'
        store = store or dispatch.authorization_store(environment, config)
        if continuation is not None:
            phase = 'continuation'
            return _continuation(environment, chain_id, stage, action, continuation, actions, now, store, state_factory, ownership, claims,
                                 review_sha256, plan_sha256, review_issued_at)
        authorization_id = operation or chain_id
        record, _, _ = store.read(authorization_id)
        # Allow fixes for teardown and for public-entry cleanup (the smoke's, or a deployed chain's entry removal) on the registered branch,
        # so a leftover entry can be removed by a later fixed commit. Creation still requires the exact authorized commit.
        smoke_cleanup = (stage == 'public-entry' and action == 'cleanup' and
                         'cleanup' in (record.get('stages') or {}).get('public-entry', []))
        commit_ok = record.get('commit') == actions.get('sha') or (
            operation is None and (stage == 'teardown' or smoke_cleanup) and
            isinstance(actions.get('sha'), str) and bool(re.fullmatch(r'[0-9a-f]{40}', actions['sha'])))
        if (record.get('id') != authorization_id or record.get('actor') != actions.get('actor') or
                record.get('actor') != actions.get('triggering_actor') or not commit_ok):
            raise ValueError('This run is not the authorized actor at the authorized commit')
        phase = 'chain_state'
        common = (store.client, store.bucket, store.account_id, store.kms_key_arn, environment)
        verifier = {'storage_protection_verifier': store.storage_protection_verifier}
        chain = (state_factory or chain_state_store.ChainStateStore)(*common, chain_id, **verifier)
        state, etag, _ = chain.read()
        if (operation is None and state['revision'] != record['commit']) or state['environment'] != environment:
            raise ValueError('Chain state differs from the authorization')
        attempts = state['stages'].get(stage, [])
        if smoke_cleanup and record.get('commit') != actions.get('sha') and not any(
                'applying' in history for history in attempts[:-1]):
            raise ValueError('Cross-revision public-entry cleanup requires an earlier apply attempt')
        mutating = action in MUTATING
        attempt = len(attempts) if mutating else len(attempts) + 1
        phase = 'scope'
        request = {name: record[name] for name in chain_authorization.REQUEST_FIELDS
                   if name not in ('environments', 'stages', 'recovery_attempt')}
        request.update(environments={environment: record['environments'][environment]},
                       stages={stage: [action]}, recovery_attempt=0 if operation else applied_before(attempts, attempt))
        context = {'actor': actions['actor'], 'repository': actions['repository'], 'ref': actions['ref'], 'permitted': True}
        chain_authorization.validate(record, request, context, now)
        phase = 'ownership'
        (ownership or chain_ownership.ChainOwnership(*common, **verifier)).require_owner(
            chain_id=chain_id, deployment_generation=state['deployment_generation'],
            revision=state['revision'], authorization_id=chain_id)
        phase = 'plan_required' if mutating else 'attempt_in_progress'
        if mutating:
            if not attempts or attempts[-1][-1] != 'planned':
                raise ValueError('A planned attempt is required before a mutation')
        elif attempts and attempts[-1][-1] not in chain_state_store.ended(stage):
            raise ValueError('The previous attempt has not ended')
        result = {'chain_id': chain_id, 'environment': environment, 'stage': stage, 'action': action,
                  'attempt': attempt, 'deployment_generation': state['deployment_generation'], 'claimed': False}
        if not mutating:
            return result
        phase = 'review'
        if not review_sha256 or not plan_sha256 or review_issued_at is None:
            raise ValueError('A review digest, a saved-plan digest and the review time are required')
        expires = min(dt.datetime.fromisoformat(record['expires_at'][:-1] + '+00:00'), review_issued_at + REVIEW_LIFETIME)
        if now >= expires:
            raise ValueError('The review or the authorization has expired')
        execution = {'authorization_id': authorization_id, 'environment': environment, 'generation': state['deployment_generation'],
                     'stage': stage, 'action': action, 'attempt': attempt, 'commit': record['commit'],
                     'review_sha256': review_sha256, 'plan_sha256': plan_sha256, 'expires_at': _stamp(expires)}
        phase = 'claim'
        claimer = claims or chain_execution_record.S3ExecutionClaims(
            store.client, store.bucket, store.account_id, store.kms_key_arn,
            'environments/%s/execution-claims' % environment)
        claimer.claim(execution, dict(execution), lambda: now, storage_protection_verified=store.storage_protection_verifier() is True)
        result['claimed'] = True
        phase = 'state_transition'
        chain.transition(etag, chain_id=chain_id, deployment_generation=state['deployment_generation'],
                         revision=state['revision'], stage=stage, attempt=attempt, status='authorized')
        return result
    except dev_continuation.ContinuationRefused as refusal:
        raise GateRefused('continuation_' + refusal.code) from None
    except Exception:
        raise GateRefused(phase) from None


def _continuation(environment, chain_id, stage, action, continuation, actions, now, store, state_factory, ownership, claims,
                  review_sha256, plan_sha256, review_issued_at):
    """The development continuation's gate: the held chain's state and ownership, the continuation's own authorization, its own claim."""
    authorization_id = continuation['authorization_id']
    record, _, _ = store.read(authorization_id)
    binding = continuation['binding_store'].read(authorization_id)
    if binding.get('chain_id') != chain_id or binding.get('environment') != environment:
        raise dev_continuation.ContinuationRefused('binding_not_for_this_chain')
    common = (store.client, store.bucket, store.account_id, store.kms_key_arn, environment)
    verifier = {'storage_protection_verifier': store.storage_protection_verifier}
    chain = (state_factory or chain_state_store.ChainStateStore)(*common, chain_id, **verifier)
    state, etag, _ = chain.read()
    claimer = claims or chain_execution_record.S3ExecutionClaims(
        store.client, store.bucket, store.account_id, store.kms_key_arn, 'environments/%s/execution-claims' % environment)
    return dev_continuation.authorize(
        binding, stage, action, now=now, actions=actions, authorization=record, state=state, etag=etag,
        ownership=ownership or chain_ownership.ChainOwnership(*common, **verifier), claims=claimer, transition=chain.transition,
        storage_protection_verified=store.storage_protection_verifier() is True,
        read_state=lambda: chain.read()[:2], conflict_error=chain_state_store.ConflictError,
        review_sha256=review_sha256, plan_sha256=plan_sha256, review_issued_at=review_issued_at)


def continuation_from_environment(store, environment, env=None):
    """None unless the opt-in development workflows set KIT_CONTINUATION_AUTHORIZATION_ID."""
    value = (env if env is not None else os.environ).get('KIT_CONTINUATION_AUTHORIZATION_ID', '')
    if not value:
        return None
    import deployment_store
    return {'authorization_id': value, 'binding_store': deployment_store.DevStore(store.client, store.bucket, store.account_id, store.kms_key_arn, environment,
                                                                         store.storage_protection_verifier)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--stage', required=True)
    parser.add_argument('--action', required=True)
    parser.add_argument('--review-sha256')
    parser.add_argument('--plan-sha256')
    parser.add_argument('--review-issued-at', help='UTC ISO-8601 time the stage review was built, ending in Z')
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'), 'sha': env.get('GITHUB_SHA'),
               'actor': env.get('GITHUB_ACTOR'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    issued = dt.datetime.fromisoformat(args.review_issued_at[:-1] + '+00:00') if args.review_issued_at else None
    try:
        store = continuation = None      # a normal run lets authorize() open the store inside its own refusal handling, exactly as before
        if env.get('KIT_CONTINUATION_AUTHORIZATION_ID'):
            store = dispatch.authorization_store(args.environment, ke.load())
            continuation = continuation_from_environment(store, args.environment, env)
        result = authorize(args.environment, args.chain_id, args.stage, args.action, actions=actions, store=store,
                           review_sha256=args.review_sha256, plan_sha256=args.plan_sha256, review_issued_at=issued, continuation=continuation)
    except GateRefused as refusal:
        parser.error('Chain gate refused at ' + str(refusal))
    print(json.dumps(result, sort_keys=True))
    output = env.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('attempt=%d\n' % result['attempt'])


if __name__ == '__main__':
    main()

"""Cleanup-only authorization for a chain whose own authorization has expired.

PROPOSED, NOT WIRED INTO ANY WORKFLOW. It exists so that resources a chain created can still be destroyed after the
72-hour authorization lifetime has passed, without weakening `chain_gate.authorize`, which keeps refusing every action
(teardown included) of an expired authorization.

A cleanup authorization is a separate, write-once record that:
  * names the same environment, chain, deployment generation and ownership identity as the expired parent, and the
    digest of the parent record, so another record cannot stand in for it;
  * is minted only after the parent has expired (so the normal path is never bypassed while it still works), by the same
    actor, from the commit the run executes, with the current configuration and lock digests;
  * can authorize only `teardown plan`, `teardown teardown` and `audit` - never a deploy, recover, pause, resume,
    journey or any create - and lives six hours;
  * needs a separate write-once approval that names the exact review and saved-plan digests a person read;
  * is refused while another workflow run of the environment is live, while the chain state differs from the snapshot
    taken at minting, when the ownership record is not this chain's, when the plan is not destroy-only, or when the plan
    touches a resource that is shared, foreign or not in the chain's own inventory;
  * claims the same single-use execution record as every other mutation, under its own id, and moves the attempt
    `planned` to `authorized` exactly as the normal gate does.
Every refusal carries only a fixed phase label.
"""
import datetime as dt
import hashlib
import json
import re

import cleanup_evidence

SCHEMA = 1
LIFETIME = dt.timedelta(hours=6)
REVIEW_LIFETIME = dt.timedelta(hours=48)
MAX_PER_CHAIN = 2
STAGE_ACTIONS = {'teardown': ['plan', 'teardown'], 'audit': ['audit']}
FIELDS = {'schema', 'kind', 'id', 'environment', 'chain_id', 'parent_authorization_id', 'parent_sha256',
          'deployment_generation', 'revision', 'state_digest', 'actor', 'repository', 'ref', 'commit',
          'config_sha256', 'lock_sha256', 'stages', 'issued_at', 'expires_at'}
APPROVAL_FIELDS = {'schema', 'cleanup_id', 'review_sha256', 'plan_sha256', 'approved_by', 'approved_at'}
SHA256 = re.compile(r'[0-9a-f]{64}\Z')
COMMIT = re.compile(r'[0-9a-f]{40}\Z')
TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
MUTATING = {('teardown', 'teardown')}


class CleanupRefused(Exception):
    """Carries only a fixed phase label. After a consumed claim, `settled` says what became of the attempt:
    'failed' (planned -> failed was recorded), 'left_planned', 'left_authorized' (needs a reviewed settle) or 'unknown'."""
    settled = None


def stamp(value):
    return value.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def moment(value):
    if not isinstance(value, str) or not value.endswith('Z'):
        raise ValueError('Invalid time')
    return dt.datetime.fromisoformat(value[:-1] + '+00:00')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def state_digest(state):
    """Everything the chain did except teardown attempts: any other change since minting makes the record stale."""
    stages = {name: history for name, history in state['stages'].items() if name != 'teardown'}
    return digest({'generation': state['deployment_generation'], 'revision': state['revision'], 'stages': stages})


def applied_something(state):
    return any(set(history) & {'applying', 'applied', 'verified'}
               for attempts in state['stages'].values() for history in attempts)


def build(parent, parent_sha256, state, *, run_id, actions, config_bytes, lock_digests, now):
    """The cleanup record for one expired chain. Refuses anything the normal path can still serve."""
    if not re.fullmatch(r'[0-9]{1,20}', str(run_id)) or not SHA256.fullmatch(parent_sha256 or ''):
        raise ValueError('Invalid cleanup request')
    if now < moment(parent['expires_at']):
        raise ValueError('The authorization has not expired; the normal path applies')
    if not applied_something(state):
        raise ValueError('Nothing was applied; a reviewed abandon releases the chain')
    environment = state['environment']
    if list(parent['environments']) != [environment]:
        raise ValueError('The parent does not name this environment alone')
    if not COMMIT.fullmatch(actions.get('sha') or '') or actions.get('actor') != parent['actor'] \
            or actions.get('triggering_actor') != parent['actor']:
        raise ValueError('Only the authorizing actor may request cleanup')
    return {'schema': SCHEMA, 'kind': 'cleanup', 'id': 'cleanup-' + str(run_id), 'environment': environment,
            'chain_id': parent['id'], 'parent_authorization_id': parent['id'], 'parent_sha256': parent_sha256,
            'deployment_generation': state['deployment_generation'], 'revision': state['revision'],
            'state_digest': state_digest(state), 'actor': parent['actor'], 'repository': actions['repository'],
            'ref': actions['ref'], 'commit': actions['sha'], 'config_sha256': hashlib.sha256(config_bytes).hexdigest(),
            'lock_sha256': dict(lock_digests), 'stages': {k: list(v) for k, v in STAGE_ACTIONS.items()},
            'issued_at': stamp(now), 'expires_at': stamp(now + LIFETIME)}


def validate_record(record):
    """Shape and scope only; time, identity and live checks are the gate's."""
    if (not isinstance(record, dict) or set(record) != FIELDS or record['schema'] != SCHEMA or record['kind'] != 'cleanup'
            or not re.fullmatch(r'cleanup-[0-9]{1,20}', str(record['id']))
            or not all(TOKEN.fullmatch(str(record[k])) for k in ('environment', 'chain_id', 'parent_authorization_id',
                                                                  'deployment_generation', 'actor'))
            or not COMMIT.fullmatch(str(record['commit'])) or not COMMIT.fullmatch(str(record['revision']))
            or not all(SHA256.fullmatch(str(record[k])) for k in ('parent_sha256', 'state_digest', 'config_sha256'))):
        raise ValueError('Invalid cleanup authorization')
    if record['stages'] != STAGE_ACTIONS:
        raise ValueError('A cleanup authorization carries the fixed teardown and audit scope only')
    if moment(record['expires_at']) - moment(record['issued_at']) > LIFETIME:
        raise ValueError('A cleanup authorization lives at most six hours')


REASON_PHASE = {'not_destroy_only': 'plan_scope', 'shared_or_foreign': 'plan_scope', 'not_owned_live': 'plan_scope',
                'dns_not_owned': 'plan_scope', 'unknown_type': 'plan_scope', 'key_pair_name': 'plan_scope',
                'inventory_stale': 'inventory', 'inventory_scope': 'inventory'}


def collect_evidence(sources, record, review_sha256, plan_sha256, config, environment, now):
    """Read the saved plan and the live inventory and prove the plan touches only this environment's own resources."""
    ctx = cleanup_evidence.context(config, environment)
    review_bytes, plan_bytes = sources.saved_plan(review_sha256, plan_sha256)
    extracted = cleanup_evidence.extract_facts(review_bytes, plan_bytes, review_sha256, plan_sha256, record['commit'])
    snapshot = sources.inventory(now)
    cleanup_evidence.check_fresh(snapshot, environment, now)
    cleanup_evidence.verify_facts(extracted['facts'], ctx, snapshot)
    return {'facts_digest': extracted['digest'], 'inventory_digest': cleanup_evidence.digest(snapshot['ids']) + ':' + cleanup_evidence.digest(snapshot['dns'])}


def authorize(environment, cleanup_id, stage, action, *, actions, now, config, parent_store, cleanup_store,
              approval_store, state_factory, ownership, claims, live_runs, prior_cleanups, sources, review_sha256=None,
              plan_sha256=None, review_issued_at=None, config_bytes=None, lock_digests=None):
    """Return the authorized attempt for a cleanup action, or raise CleanupRefused(phase).

    `sources` supplies the evidence and nothing the caller can pre-compute: `saved_plan(review_sha256, plan_sha256)` returns
    the exact review bytes and plan-JSON bytes, and `inventory(now)` returns a live snapshot (`cleanup_evidence.observe`).
    The plan facts, the ownership verdict and the approval are all re-derived from those, bound to the approved digests,
    and re-read immediately before the claim; any difference is a race and refuses."""
    phase = 'configuration'
    try:
        if environment not in config.get('environments', {}):
            raise ValueError('Unregistered environment')
        if (actions.get('repository') != config['github']['repository'] or
                actions.get('ref') != 'refs/heads/' + config['github']['branch']):
            raise ValueError('Repository or ref differs')
        phase = 'cleanup_read'
        record, _, _ = cleanup_store.read(cleanup_id)
        validate_record(record)
        if record['id'] != cleanup_id or record['environment'] != environment:
            raise ValueError('Cleanup authorization differs')
        phase = 'actor'
        if record['actor'] != actions.get('actor') or record['actor'] != actions.get('triggering_actor'):
            raise ValueError('Not the authorizing actor')
        phase = 'commit'
        if (record['commit'] != actions.get('sha') or record['repository'] != actions['repository'] or record['ref'] != actions['ref']
                or record['config_sha256'] != hashlib.sha256(config_bytes or b'').hexdigest()
                or record['lock_sha256'] != dict(lock_digests or {})):
            raise ValueError('Not the commit and sources the cleanup authorization names')
        phase = 'parent'
        parent, _, parent_sha = parent_store.read(record['parent_authorization_id'])
        if parent_sha != record['parent_sha256'] or parent['id'] != record['chain_id'] or parent['actor'] != record['actor'] \
                or list(parent['environments']) != [environment]:
            raise ValueError('Parent authorization differs')
        phase = 'parent_not_expired'
        parent_expires = moment(parent['expires_at'])
        if now < parent_expires:
            raise ValueError('The parent has not expired; the normal gate applies')
        phase = 'lifetime'
        if not moment(record['issued_at']) >= parent_expires or not moment(record['issued_at']) <= now < moment(record['expires_at']):
            raise ValueError('The cleanup authorization is not current')
        phase = 'scope'
        if stage not in record['stages'] or action not in record['stages'][stage]:
            raise ValueError('Outside the cleanup scope')
        phase = 'limit'
        if len([c for c in prior_cleanups if c != cleanup_id]) >= MAX_PER_CHAIN:
            raise ValueError('Too many cleanup authorizations for this chain')
        phase = 'live_owner'
        if live_runs():
            raise ValueError('Another workflow run of this environment is live')
        phase = 'chain_state'
        chain = state_factory()
        state, etag, _ = chain.read()
        if (state['environment'] != environment or state['deployment_generation'] != record['deployment_generation']
                or state['revision'] != record['revision'] or state_digest(state) != record['state_digest']):
            raise ValueError('Chain state differs from the snapshot')
        attempts = state['stages'].get(stage, [])
        mutating = (stage, action) in MUTATING
        attempt = len(attempts) if mutating else len(attempts) + 1
        phase = 'ownership'
        owner_version = ownership.require_owner(chain_id=record['chain_id'], deployment_generation=record['deployment_generation'],
                                                revision=record['revision'], authorization_id=record['parent_authorization_id'])
        phase = 'plan_required' if mutating else 'attempt_in_progress'
        if mutating:
            if not attempts or attempts[-1][-1] != 'planned':
                raise ValueError('A planned attempt is required')
        elif attempts and attempts[-1][-1] not in ('failed', 'expired'):
            raise ValueError('The previous attempt has not ended')
        result = {'cleanup_id': cleanup_id, 'chain_id': record['chain_id'], 'environment': environment, 'stage': stage,
                  'action': action, 'attempt': attempt, 'deployment_generation': record['deployment_generation'],
                  'claimed': False}
        if not mutating:
            return result
        phase = 'review'
        issued = moment(record['issued_at'])
        if (not SHA256.fullmatch(review_sha256 or '') or not SHA256.fullmatch(plan_sha256 or '') or review_issued_at is None
                or review_issued_at < issued or now >= review_issued_at + REVIEW_LIFETIME):
            raise ValueError('A review built under this cleanup authorization is required')
        phase = 'approval'
        approval, approval_version, approval_sha = approval_store.read(cleanup_id)
        if (set(approval) != APPROVAL_FIELDS or approval['cleanup_id'] != cleanup_id or approval['approved_by'] != record['actor']
                or approval['review_sha256'] != review_sha256 or approval['plan_sha256'] != plan_sha256
                or moment(approval['approved_at']) < review_issued_at or moment(approval['approved_at']) > now):
            raise ValueError('The exact review and plan were not approved')
        phase = 'plan_evidence'
        try:
            evidence = collect_evidence(sources, record, review_sha256, plan_sha256, config, environment, now)
        except cleanup_evidence.EvidenceRefused as refused:
            phase = REASON_PHASE.get(str(refused), 'plan_evidence')
            raise
        phase = 'race'
        bound = {'facts': evidence['facts_digest'], 'inventory': evidence['inventory_digest'], 'approval': approval_sha,
                 'approval_version': approval_version, 'ownership_version': owner_version, 'state_etag': etag}
        # Re-read every source immediately before the claim. A resource, owner, approval, plan or run that changed since
        # the first read is a race, and a claim is never made on a changed picture.
        again = collect_evidence(sources, record, review_sha256, plan_sha256, config, environment, now)
        approval_again = approval_store.read(cleanup_id)
        _, etag_again, _ = chain.read()
        owner_again = ownership.require_owner(chain_id=record['chain_id'], deployment_generation=record['deployment_generation'],
                                              revision=record['revision'], authorization_id=record['parent_authorization_id'])
        if (again['facts_digest'] != bound['facts'] or again['inventory_digest'] != bound['inventory']
                or (approval_again[2], approval_again[1]) != (bound['approval'], bound['approval_version'])
                or etag_again != etag or owner_again != owner_version or live_runs()):
            raise ValueError('Evidence changed between the check and the claim')
        result['evidence'] = bound
        expires = min(moment(record['expires_at']), review_issued_at + REVIEW_LIFETIME)
        execution = {'authorization_id': cleanup_id, 'environment': environment, 'generation': record['deployment_generation'],
                     'stage': stage, 'action': action, 'attempt': attempt, 'commit': record['commit'],
                     'review_sha256': review_sha256, 'plan_sha256': plan_sha256, 'expires_at': stamp(expires)}
        phase = 'claim'
        claims.claim(execution, dict(execution), lambda: now, storage_protection_verified=True)
        result['claimed'] = True
        phase = 'state_transition'
        identity = dict(chain_id=state['chain_id'], deployment_generation=state['deployment_generation'],
                        revision=state['revision'], stage=stage, attempt=attempt)
        try:
            chain.transition(etag, status='authorized', **identity)
        except Exception:
            # The claim is consumed and never retried, and nothing executes: the caller gets a refusal, not a result.
            refusal = CleanupRefused('transition_after_claim')
            refusal.settled = settle_consumed_claim(state_factory, identity)
            raise refusal from None
        result['sequence_after'] = state['sequence'] + 1
        return result
    except CleanupRefused:
        raise
    except Exception:
        raise CleanupRefused(phase) from None


def settle_consumed_claim(state_factory, identity):
    """After a claim was consumed but `planned -> authorized` did not land, leave nothing that looks executable.

    Re-read the state. Only an attempt still `planned` is moved to `failed` (a conditional write on the fresh etag, so it
    cannot overwrite another writer); that frees a retry, which needs a new plan, a new claim and, at most
    MAX_PER_CHAIN times, a new cleanup authorization. An attempt that is `authorized` may be our own write whose reply was
    lost or another run's: it is left untouched for a reviewed settle, and since the gate returned no result nothing
    proceeds. Never raises."""
    try:
        chain = state_factory()
        state, etag, _ = chain.read()
        history = state['stages'].get(identity['stage'], [])
        if len(history) != identity['attempt']:
            return 'unknown'
        status = history[-1][-1]
        if status == 'planned':
            chain.transition(etag, status='failed', **identity)
            return 'failed'
        return 'left_authorized' if status == 'authorized' else 'unknown'
    except Exception:
        return 'left_planned'


def confirm_before_apply(result, *, environment, cleanup_id, record, review_sha256, plan_sha256, now, config, state_factory,
                         ownership, live_runs, sources):
    """The executor's own check, immediately before `authorized -> applying`. Raise CleanupRefused(phase) or return.

    Time passes between the gate's last read and execution, and rereading cannot make that interval zero. What this adds is a
    second, independent look after the claim and an arbiter that does not depend on either look: the `authorized ->
    applying` write is conditional on the etag read here, so exactly one executor can start, and a replay finds the attempt
    already `applying`. The executor refuses unless the attempt is still `authorized` as the gate left it (the state
    sequence has not moved), the owner is unchanged, no other run is live, and the saved plan and live inventory still
    produce the digests the gate bound."""
    phase = 'confirm_state'
    try:
        chain = state_factory()
        state, etag, _ = chain.read()
        history = state['stages'].get(result['stage'], [])
        if (state['environment'] != environment or len(history) != result['attempt'] or history[-1][-1] != 'authorized'
                or state['sequence'] != result['sequence_after']
                or state['deployment_generation'] != record['deployment_generation'] or state['revision'] != record['revision']):
            raise ValueError('The authorized attempt is not as the gate left it')
        phase = 'confirm_owner'
        bound = result['evidence']
        if ownership.require_owner(chain_id=record['chain_id'], deployment_generation=record['deployment_generation'],
                                   revision=record['revision'], authorization_id=record['parent_authorization_id']) != bound['ownership_version']:
            raise ValueError('The owner changed')
        phase = 'confirm_live_runs'
        if live_runs():
            raise ValueError('Another run is live')
        phase = 'confirm_evidence'
        again = collect_evidence(sources, record, review_sha256, plan_sha256, config, environment, now)
        if again['facts_digest'] != bound['facts'] or again['inventory_digest'] != bound['inventory']:
            raise ValueError('The plan or the inventory changed since the claim')
        phase = 'confirm_transition'
        chain.transition(etag, chain_id=state['chain_id'], deployment_generation=state['deployment_generation'],
                         revision=state['revision'], stage=result['stage'], attempt=result['attempt'], status='applying')
        return {'stage': result['stage'], 'attempt': result['attempt'], 'status': 'applying'}
    except Exception:
        raise CleanupRefused(phase) from None

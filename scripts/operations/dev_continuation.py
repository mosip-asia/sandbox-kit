"""A temporary development continuation of one RDI chain. New, isolated, and not called by any workflow or existing gate yet.

The development path: a chain `C0` builds capacity, hosts, Observation and Rancher and is HELD before the platform apply (an explicit opt-in).
Later runs, each at its own commit, continue the SAME chain, generation and ownership with the platform stage and onward, without repeating the hosts.
Finally one reviewed teardown, inventory and release ends it. This module holds the rules; it reads and writes no store itself (the stores and the claim
writer are passed in), so every rule is testable with the real validators and fakes.

How the commit-bound authorization is kept. A continuation run creates its own ordinary, write-once authorization `A1` (id `chain-<run id>`, bound to that run
and commit by the existing code). `bind` ties A1 to the held chain in one write-once binding record; `authorize` then runs the same checks as `chain_gate`
(actor, exact commit, scope, ownership, attempt rules, review lifetime) and claims under A1's own id, so no claim, review or plan of an earlier run can be
reused. Ownership is never handed over: it stays the held chain's, and the continuation must find it exactly so.

What it refuses (fixed codes, never values): an expired session (only teardown remains), a chain that is not held by itself, a released or foreign owner,
a stage that was already preserved, an attempt still in progress, changed preserved inputs or outputs, an authorization that is not for this run and
commit, a plan that was already used or is stale, and a platform with any mutation evidence being treated as fresh.
"""
import datetime as dt
import re

import chain_authorization

SCHEMA = 1
PRESERVED = ('capacity', 'hosts', 'observation', 'rancher')
COMPLETE_STAGES = ('capacity', 'hosts', 'platform', 'mosip', 'pause', 'resume')   # a COMPLETE hold (selection profile): everything the chain deploys has applied; nothing is left to continue
CONTINUABLE = ('platform', 'mosip', 'pause', 'resume', 'vpn-journey')    # stages a continuation may run; the preserved stages and the teardown are never run here
SESSION_LIFETIME = dt.timedelta(hours=48)             # the default hold (2 days); a setup may ask for 2 to 7 days (hold_days)
DEFAULT_HOLD_DAYS, MAX_HOLD_DAYS = 2, 7
CLEANUP_MARGIN = dt.timedelta(hours=24)               # the part of the setup authorization after the session, kept for the reviewed teardown
REVIEW_LIFETIME = dt.timedelta(hours=48)              # as chain_gate
MUTATING = frozenset({'deploy', 'recover', 'pause', 'resume', 'journey'})
SHA256 = re.compile(r'[0-9a-f]{64}\Z')
TOKEN = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\Z')
APPLIED = ('applied', 'verified')
INSPECT = ('verify', 'inspect')                          # the one read-only call the diagnostics make (net_diagnostic): no claim, no attempt, no state write
REPAIR = ('mosip', 'recover')                            # the one call the narrow Job repair makes; judged, never claimed (the repair has its own checks and evidence)
INSPECT_AUTHORIZATION_MAX_AGE = dt.timedelta(hours=6)    # the inspect run's own authorization must have been issued by this very run
ENDED = ('failed', 'expired')


class ContinuationRefused(ValueError):
    """Carries a fixed reason code, never a value."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _stamp(value):
    return value.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _parse(value):
    if not isinstance(value, str) or not value.endswith('Z'):
        raise ContinuationRefused('bad_time')
    return dt.datetime.fromisoformat(value[:-1] + '+00:00')


def _digests(value):
    if not isinstance(value, dict) or not value or any(not isinstance(k, str) or not isinstance(v, str) or not SHA256.fullmatch(v) for k, v in value.items()):
        raise ContinuationRefused('bad_outputs')
    return dict(sorted(value.items()))


def hold(state, authorization, outputs, preserved_inputs_sha256, now, hold_days=DEFAULT_HOLD_DAYS):
    """The hold record the setup run writes when it stops before the platform apply, or a refusal."""
    stages = state['stages']
    for stage in PRESERVED:
        attempts = stages.get(stage)
        if not attempts or attempts[-1][-1] not in APPLIED:
            raise ContinuationRefused('earlier_stage_not_applied')
    if any(stage in stages for stage in CONTINUABLE) or 'teardown' in stages:
        raise ContinuationRefused('past_the_hold_point')
    if set(outputs) != set(PRESERVED) or not isinstance(preserved_inputs_sha256, str) or not SHA256.fullmatch(preserved_inputs_sha256):
        raise ContinuationRefused('bad_outputs')
    if authorization.get('id') != state['chain_id'] or authorization.get('commit') != state['revision']:
        raise ContinuationRefused('authorization_not_the_chains')
    auth_expires = _parse(authorization['expires_at'])
    if type(hold_days) is not int or not DEFAULT_HOLD_DAYS <= hold_days <= MAX_HOLD_DAYS:
        raise ContinuationRefused('bad_hold_days')
    session_expires = min(now + dt.timedelta(days=hold_days), auth_expires - CLEANUP_MARGIN)     # never beyond the margin the authorization leaves for the teardown
    if session_expires <= now:
        raise ContinuationRefused('authorization_too_short')
    return {'schema': SCHEMA, 'environment': state['environment'], 'chain_id': state['chain_id'], 'deployment_generation': state['deployment_generation'],
            'setup_revision': state['revision'], 'actor': authorization['actor'], 'held_at': _stamp(now), 'session_expires_at': _stamp(session_expires),
            'hold_days': hold_days, 'authorization_expires_at': authorization['expires_at'],
            'preserved': {stage: {'attempt': len(stages[stage]), 'outputs': _digests(outputs[stage])} for stage in PRESERVED},
            'preserved_inputs_sha256': preserved_inputs_sha256,
            # The session deadline is a MANUAL deadline: nothing stops the environment, the cost or the retained clusters when it passes. After it,
            # further continuations are refused and only the reviewed teardown remains; a person must run it (the finish workflow).
            'deadline': {'kind': 'manual', 'enforced_automatically': False, 'after_deadline': 'continuations_refused_teardown_only'}}


def hold_complete(state, authorization, preserved_inputs_sha256, now, hold_days=DEFAULT_HOLD_DAYS):
    """The hold record of a chain that finished its whole deployment (capacity, hosts, platform, MOSIP, pause, resume) and is left RUNNING for testing, or a refusal.

    It is a FINAL hold (`kind: complete`): there is nothing to continue, repair or inspect through the DEV path, so `bind`, `bind_inspect` and `bind_repair` refuse it. Only the
    existing `finish` and `bind_cleanup` (the reviewed teardown, inventory and release) use it, and they read only the fields it shares with the continuation hold."""
    stages = state['stages']
    for stage in COMPLETE_STAGES:
        attempts = stages.get(stage)
        if not attempts or attempts[-1][-1] not in APPLIED:
            raise ContinuationRefused('earlier_stage_not_applied')
    if 'teardown' in stages:
        raise ContinuationRefused('past_the_hold_point')
    if not isinstance(preserved_inputs_sha256, str) or not SHA256.fullmatch(preserved_inputs_sha256):
        raise ContinuationRefused('bad_outputs')
    if authorization.get('id') != state['chain_id'] or authorization.get('commit') != state['revision']:
        raise ContinuationRefused('authorization_not_the_chains')
    auth_expires = _parse(authorization['expires_at'])
    if type(hold_days) is not int or not DEFAULT_HOLD_DAYS <= hold_days <= MAX_HOLD_DAYS:
        raise ContinuationRefused('bad_hold_days')
    session_expires = min(now + dt.timedelta(days=hold_days), auth_expires - CLEANUP_MARGIN)
    if session_expires <= now:
        raise ContinuationRefused('authorization_too_short')
    return {'schema': SCHEMA, 'kind': 'complete', 'environment': state['environment'], 'chain_id': state['chain_id'], 'deployment_generation': state['deployment_generation'],
            'setup_revision': state['revision'], 'actor': authorization['actor'], 'held_at': _stamp(now), 'session_expires_at': _stamp(session_expires),
            'hold_days': hold_days, 'authorization_expires_at': authorization['expires_at'],
            'applied': {stage: {'attempt': len(stages[stage]), 'status': stages[stage][-1][-1]} for stage in COMPLETE_STAGES},
            'preserved_inputs_sha256': preserved_inputs_sha256,
            'deadline': {'kind': 'manual', 'enforced_automatically': False, 'after_deadline': 'teardown_only'}}


def _refuse_final(held):
    if isinstance(held, dict) and held.get('kind') == 'complete':
        raise ContinuationRefused('hold_is_final')


LIVENESS_MAX_AGE = dt.timedelta(minutes=5)
LIVE_STATUSES = frozenset({'in_progress'})            # GitHub run statuses: queued, in_progress, completed, waiting, requested, pending


def _check_runs(liveness, run_id, setup_run_id, now):
    """The run part of the liveness evidence: this run is live, the setup run is done, and no other run is `in_progress`. Point-in-time and advisory (see the module notes).
    Only `in_progress` counts as live: a queued run waits behind this one in its workflow concurrency group."""
    if not isinstance(liveness, dict) or set(liveness) != {'runs', 'setup_run', 'guard_present', 'observed_at'}:
        raise ContinuationRefused('liveness_unproven')
    if now - _parse(liveness['observed_at']) > LIVENESS_MAX_AGE or _parse(liveness['observed_at']) > now + dt.timedelta(minutes=1):
        raise ContinuationRefused('liveness_unproven')
    runs = liveness['runs']
    if not isinstance(runs, list) or not any(isinstance(r, dict) and r.get('id') == run_id and r.get('status') in LIVE_STATUSES for r in runs):
        raise ContinuationRefused('liveness_unproven')                    # the listing must at least show this run itself as live, or it is not a real listing
    setup = liveness['setup_run']
    if not isinstance(setup, dict) or setup.get('id') != setup_run_id or setup.get('status') != 'completed':
        raise ContinuationRefused('setup_run_live')
    if any(isinstance(r, dict) and r.get('id') != run_id and r.get('status') in LIVE_STATUSES for r in runs):
        raise ContinuationRefused('another_run_live')                     # queued and pending runs wait behind this one in the concurrency group


def _check_liveness(liveness, run_id, setup_run_id, now):
    """Evidence that nothing else is running against the held chain right now, and that no environment guard is held. Point-in-time and advisory: it narrows the
    window, the hard guarantees are elsewhere (see the module notes): the workflow concurrency group, the environment guard, the conditional state write and the
    write-once binding."""
    _check_runs(liveness, run_id, setup_run_id, now)
    if liveness['guard_present'] is not False:
        raise ContinuationRefused('guard_held')                           # an abandoned guard needs the existing reconciliation, never a takeover


def bind(held, *, now, authorization, run_id, actions, state, ownership, outputs_now, preserved_inputs_now, liveness, used_authorizations=()):
    """The write-once binding of a continuation authorization to the held chain, or a refusal. Judges; writes nothing."""
    _refuse_final(held)
    if not isinstance(held, dict) or held.get('schema') != SCHEMA:
        raise ContinuationRefused('bad_hold')
    if _parse(held['session_expires_at']) <= now:
        raise ContinuationRefused('session_expired')                      # only the reviewed teardown remains
    if state['chain_id'] != held['chain_id'] or state['deployment_generation'] != held['deployment_generation'] or state['revision'] != held['setup_revision'] \
            or state['environment'] != held['environment']:
        raise ContinuationRefused('state_differs_from_hold')
    expected_owner = {'schema': 1, 'environment': held['environment'], 'chain_id': held['chain_id'], 'deployment_generation': held['deployment_generation'],
                      'revision': held['setup_revision'], 'authorization_id': held['chain_id']}
    if ownership is None or ownership.get('status') == 'released':
        raise ContinuationRefused('not_held')
    if ownership != expected_owner:
        raise ContinuationRefused('live_owner_differs')                    # another chain, a changed record: never a second live owner
    if not isinstance(run_id, str) or not re.fullmatch(r'[0-9]{1,20}', run_id) or authorization.get('id') != 'chain-' + run_id:
        raise ContinuationRefused('authorization_not_for_this_run')
    _check_liveness(liveness, run_id, held['chain_id'].removeprefix('chain-'), now)
    if authorization['id'] == held['chain_id'] or authorization['id'] in used_authorizations:
        raise ContinuationRefused('authorization_not_fresh')
    if authorization.get('commit') != actions.get('sha') or authorization.get('actor') != actions.get('actor') or \
            authorization.get('actor') != actions.get('triggering_actor') or authorization.get('actor') != held['actor']:
        raise ContinuationRefused('authorization_not_for_this_commit_and_actor')
    if now >= _parse(authorization['expires_at']):
        raise ContinuationRefused('authorization_expired')
    if preserved_inputs_now != held['preserved_inputs_sha256']:
        raise ContinuationRefused('preserved_inputs_changed')
    if set(outputs_now) != set(PRESERVED) or any(_digests(outputs_now[s]) != held['preserved'][s]['outputs'] for s in PRESERVED):
        raise ContinuationRefused('retained_outputs_changed')
    for stage in PRESERVED:                                                # the preserved stages must still read as applied, and nothing is in flight
        attempts = state['stages'].get(stage)
        if not attempts or attempts[-1][-1] not in APPLIED or len(attempts) != held['preserved'][stage]['attempt']:
            raise ContinuationRefused('preserved_stage_changed')
    return {'schema': SCHEMA, 'environment': held['environment'], 'chain_id': held['chain_id'], 'deployment_generation': held['deployment_generation'],
            'setup_revision': held['setup_revision'], 'authorization_id': authorization['id'], 'commit': authorization['commit'],
            'bound_at': _stamp(now), 'session_expires_at': held['session_expires_at']}


def bind_inspect(held, *, now, authorization, run_id, actions, state, ownership, liveness):
    """The write-once binding of a fresh authorization to the held chain for READ-ONLY diagnostics only (`verify`/`inspect`).

    Needs the hold, the exact owner, the held chain's state, this run's own fresh authorization (`chain-<run id>`, issued by this run within six hours) at this commit and
    actor, this run to be live, the setup run to be done, and NO other run `in_progress`. A held environment guard and an already torn-down chain are not refusals (a read does
    not need the guard, and the evidence of how a chain failed may still be wanted). It refuses another live run although a read cannot conflict with it: GitHub keeps one
    pending job per concurrency group and cancels an older pending one when a newer one queues, so a diagnostic queued behind a live run could cancel that run's next job.
    The real protection against overlap is the workflow-level group `sandbox-kit-dev-<repo>-<env>` that this workflow shares with the DEV continuation, finish, cleanup and
    settle; this check narrows the window for the setup run, which is not in it. It writes the binding and nothing else: no attempt, no claim, no state transition."""
    _refuse_final(held)
    if not isinstance(held, dict) or held.get('schema') != SCHEMA:
        raise ContinuationRefused('bad_hold')
    if state['chain_id'] != held['chain_id'] or state['deployment_generation'] != held['deployment_generation'] or state['revision'] != held['setup_revision'] \
            or state['environment'] != held['environment']:
        raise ContinuationRefused('state_differs_from_hold')
    expected_owner = {'schema': 1, 'environment': held['environment'], 'chain_id': held['chain_id'], 'deployment_generation': held['deployment_generation'],
                      'revision': held['setup_revision'], 'authorization_id': held['chain_id']}
    if ownership is None or ownership.get('status') == 'released':
        raise ContinuationRefused('not_held')
    if ownership != expected_owner:
        raise ContinuationRefused('live_owner_differs')
    if not isinstance(run_id, str) or not re.fullmatch(r'[0-9]{1,20}', run_id) or authorization.get('id') != 'chain-' + run_id:
        raise ContinuationRefused('authorization_not_for_this_run')
    _check_runs(liveness, run_id, held['chain_id'].removeprefix('chain-'), now)
    if authorization['id'] == held['chain_id']:
        raise ContinuationRefused('authorization_not_fresh')
    if authorization.get('commit') != actions.get('sha') or authorization.get('actor') != actions.get('actor') or \
            authorization.get('actor') != actions.get('triggering_actor') or authorization.get('actor') != held['actor']:
        raise ContinuationRefused('authorization_not_for_this_commit_and_actor')
    if now >= _parse(authorization['expires_at']) or now - _parse(authorization['issued_at']) > INSPECT_AUTHORIZATION_MAX_AGE:
        raise ContinuationRefused('authorization_expired')
    return {'schema': SCHEMA, 'mode': 'inspect', 'environment': held['environment'], 'chain_id': held['chain_id'],
            'deployment_generation': held['deployment_generation'], 'setup_revision': held['setup_revision'], 'authorization_id': authorization['id'],
            'commit': authorization['commit'], 'bound_at': _stamp(now), 'session_expires_at': authorization['expires_at']}


def bind_repair(held, *, now, authorization, run_id, actions, state, ownership, liveness):
    """The write-once binding of a fresh authorization to the held chain for the narrow Job repair (`mosip`/`recover`, never claimed).

    Everything `bind_inspect` needs, and more because this one changes something: nothing else may be `in_progress`, NO environment guard may be held (the repair takes the
    guard itself), the chain must not have started a teardown, and the MOSIP stage's newest attempt must have FAILED (never planned, authorized or applying: another run
    owns an open attempt). The repair then checks the Job itself, immediately before it changes anything."""
    _refuse_final(held)
    if not isinstance(held, dict) or held.get('schema') != SCHEMA:
        raise ContinuationRefused('bad_hold')
    if state['chain_id'] != held['chain_id'] or state['deployment_generation'] != held['deployment_generation'] or state['revision'] != held['setup_revision'] \
            or state['environment'] != held['environment']:
        raise ContinuationRefused('state_differs_from_hold')
    expected_owner = {'schema': 1, 'environment': held['environment'], 'chain_id': held['chain_id'], 'deployment_generation': held['deployment_generation'],
                      'revision': held['setup_revision'], 'authorization_id': held['chain_id']}
    if ownership is None or ownership.get('status') == 'released':
        raise ContinuationRefused('not_held')
    if ownership != expected_owner:
        raise ContinuationRefused('live_owner_differs')
    if 'teardown' in state['stages']:
        raise ContinuationRefused('teardown_started')
    mosip = state['stages'].get('mosip') or []
    if not mosip or mosip[-1][-1] != 'failed':
        raise ContinuationRefused('mosip_has_no_failed_newest_attempt')
    if not isinstance(run_id, str) or not re.fullmatch(r'[0-9]{1,20}', run_id) or authorization.get('id') != 'chain-' + run_id:
        raise ContinuationRefused('authorization_not_for_this_run')
    _check_liveness(liveness, run_id, held['chain_id'].removeprefix('chain-'), now)
    if authorization['id'] == held['chain_id']:
        raise ContinuationRefused('authorization_not_fresh')
    if authorization.get('commit') != actions.get('sha') or authorization.get('actor') != actions.get('actor') or \
            authorization.get('actor') != actions.get('triggering_actor') or authorization.get('actor') != held['actor']:
        raise ContinuationRefused('authorization_not_for_this_commit_and_actor')
    if now >= _parse(authorization['expires_at']) or now - _parse(authorization['issued_at']) > INSPECT_AUTHORIZATION_MAX_AGE:
        raise ContinuationRefused('authorization_expired')
    return {'schema': SCHEMA, 'mode': 'repair', 'environment': held['environment'], 'chain_id': held['chain_id'],
            'deployment_generation': held['deployment_generation'], 'setup_revision': held['setup_revision'], 'authorization_id': authorization['id'],
            'commit': authorization['commit'], 'bound_at': _stamp(now), 'session_expires_at': authorization['expires_at']}


CLEANUP_STAGES = ('teardown',)
CLEANUP_ACTIONS = frozenset({'plan', 'teardown'})
CLEANUP_MUTATING = frozenset({'teardown'})              # the teardown's `plan` is non-mutating, exactly as in chain_gate.MUTATING
CLEANUP_AUTHORIZATION_MAX_AGE = dt.timedelta(hours=6)   # the cleanup run's own authorization must have been issued by this very run


def bind_cleanup(held, *, now, authorization, run_id, actions, state, ownership, liveness):
    """The write-once binding of a fresh authorization to the held chain for the REVIEWED TEARDOWN ONLY, usable after the setup authorization has expired.

    It is the continuation binding with the parts that do not matter for a teardown removed and nothing else relaxed: the hold must exist and be this chain's, the
    chain state, generation, revision and ownership must still be the held chain's (a released or foreign owner, a torn-down chain are refused), nothing else may be
    live, and the authorization must be this run's own (`chain-<run id>`), issued to the same actor at this commit, unexpired and not the setup authorization.
    The session (continue) deadline does NOT apply, the setup authorization's expiry does NOT apply, the retained-output and input digests are NOT compared (a
    teardown reviews the real resources). An environment guard left by a dead run IS a refusal (`guard_held`), as in `bind`: the teardown apply only reconciles a guard of
    its own run, so proceeding would fail later and midway; the existing guard reconciliation comes first. The
    binding records `mode: cleanup` and an expiry equal to the cleanup authorization's, so `authorize` allows only the teardown stage and only until then."""
    if not isinstance(held, dict) or held.get('schema') != SCHEMA:
        raise ContinuationRefused('bad_hold')
    if state['chain_id'] != held['chain_id'] or state['deployment_generation'] != held['deployment_generation'] or state['revision'] != held['setup_revision'] \
            or state['environment'] != held['environment']:
        raise ContinuationRefused('state_differs_from_hold')
    if any(history[-1] == 'verified' for history in state['stages'].get('teardown', [])):
        raise ContinuationRefused('already_torn_down')
    if now < _parse(held['authorization_expires_at']):
        raise ContinuationRefused('setup_authorization_not_expired')       # until then the finish workflow is the way; this binding is only for after the expiry
    expected_owner = {'schema': 1, 'environment': held['environment'], 'chain_id': held['chain_id'], 'deployment_generation': held['deployment_generation'],
                      'revision': held['setup_revision'], 'authorization_id': held['chain_id']}
    if ownership is None or ownership.get('status') == 'released':
        raise ContinuationRefused('not_held')
    if ownership != expected_owner:
        raise ContinuationRefused('live_owner_differs')
    if not isinstance(run_id, str) or not re.fullmatch(r'[0-9]{1,20}', run_id) or authorization.get('id') != 'chain-' + run_id:
        raise ContinuationRefused('authorization_not_for_this_run')
    _check_liveness(liveness, run_id, held['chain_id'].removeprefix('chain-'), now)
    if authorization['id'] == held['chain_id']:
        raise ContinuationRefused('authorization_not_fresh')
    if authorization.get('commit') != actions.get('sha') or authorization.get('actor') != actions.get('actor') or \
            authorization.get('actor') != actions.get('triggering_actor') or authorization.get('actor') != held['actor']:
        raise ContinuationRefused('authorization_not_for_this_commit_and_actor')
    if now >= _parse(authorization['expires_at']) or now - _parse(authorization['issued_at']) > CLEANUP_AUTHORIZATION_MAX_AGE:
        raise ContinuationRefused('authorization_expired')
    return {'schema': SCHEMA, 'mode': 'cleanup', 'environment': held['environment'], 'chain_id': held['chain_id'],
            'deployment_generation': held['deployment_generation'], 'setup_revision': held['setup_revision'], 'authorization_id': authorization['id'],
            'commit': authorization['commit'], 'bound_at': _stamp(now), 'session_expires_at': authorization['expires_at']}


def authorize(binding, stage, action, *, now, actions, authorization, state, etag, ownership, claims, transition, storage_protection_verified,
              read_state, conflict_error, review_sha256=None, plan_sha256=None, review_issued_at=None, consumed_plans=(), consumed_reviews=()):
    """The continuation's gate: the same checks as `chain_gate.authorize`, under the continuation authorization. Returns the authorized attempt.

    `ownership.require_owner(**fields)`, `claims.claim(record, expected, clock, storage_protection_verified=...)` and `transition(etag, **fields)` are the real
    stores' methods (or fakes with the same shape). `storage_protection_verified` is passed to the claim writer exactly as the normal gate passes it."""
    if _parse(binding['session_expires_at']) <= now:
        raise ContinuationRefused('session_expired')
    mode = binding.get('mode')
    read_only = (stage, action) == INSPECT
    repair = (stage, action) == REPAIR and mode == 'repair'
    cleanup = mode == 'cleanup'
    if cleanup and action not in CLEANUP_ACTIONS:
        raise ContinuationRefused('stage_not_continuable')                 # a cleanup binding runs the teardown's plan and apply and nothing else (never delete-data)
    if not (repair if mode == 'repair' else read_only if mode == 'inspect' else stage in CLEANUP_STAGES if cleanup else (stage in CONTINUABLE or read_only)):
        raise ContinuationRefused('stage_not_continuable')                 # capacity, hosts, Observation and Rancher are preserved and never re-run; a cleanup binding runs only the teardown
    if (authorization.get('id') != binding['authorization_id'] or authorization.get('commit') != binding['commit'] or
            authorization.get('commit') != actions.get('sha') or authorization.get('actor') != actions.get('actor') or
            authorization.get('actor') != actions.get('triggering_actor')):
        raise ContinuationRefused('authorization_not_for_this_commit_and_actor')
    if (state['chain_id'] != binding['chain_id'] or state['deployment_generation'] != binding['deployment_generation'] or
            state['revision'] != binding['setup_revision'] or state['environment'] != binding['environment']):
        raise ContinuationRefused('state_differs_from_binding')
    attempts = state['stages'].get(stage, [])
    mutating = action in (CLEANUP_MUTATING if cleanup else MUTATING)
    attempt = len(attempts) if mutating else len(attempts) + 1
    request = {name: authorization[name] for name in chain_authorization.REQUEST_FIELDS if name not in ('environments', 'stages', 'recovery_attempt')}
    request.update(environments={binding['environment']: authorization['environments'][binding['environment']]},
                   stages={stage: [action]}, recovery_attempt=max(attempt, 1) - 1)
    try:
        chain_authorization.validate(authorization, request, {'actor': actions['actor'], 'repository': actions['repository'], 'ref': actions['ref'],
                                                              'permitted': True}, now)
    except Exception:
        raise ContinuationRefused('scope') from None
    try:
        ownership.require_owner(chain_id=binding['chain_id'], deployment_generation=binding['deployment_generation'],
                                revision=binding['setup_revision'], authorization_id=binding['chain_id'])
    except Exception:
        raise ContinuationRefused('ownership') from None
    if repair:
        return {'chain_id': binding['chain_id'], 'authorization_id': binding['authorization_id'], 'stage': stage, 'action': action, 'attempt': 1,
                'deployment_generation': binding['deployment_generation'], 'claimed': False}
    if read_only:
        # Read-only diagnostics: judged exactly as above (authorization, scope, state, owner), then nothing is claimed, planned or written.
        return {'chain_id': binding['chain_id'], 'authorization_id': binding['authorization_id'], 'stage': stage, 'action': action, 'attempt': 1,
                'deployment_generation': binding['deployment_generation'], 'claimed': False}
    if mutating:
        if not attempts or attempts[-1][-1] != 'planned':
            raise ContinuationRefused('plan_required')
    elif attempts and attempts[-1][-1] not in ENDED:
        raise ContinuationRefused('attempt_in_progress')
    result = {'chain_id': binding['chain_id'], 'authorization_id': binding['authorization_id'], 'stage': stage, 'action': action, 'attempt': attempt,
              'deployment_generation': binding['deployment_generation'], 'claimed': False}
    if not mutating:
        return result
    if not review_sha256 or not plan_sha256 or review_issued_at is None:
        raise ContinuationRefused('review')
    if plan_sha256 in consumed_plans or review_sha256 in consumed_reviews:
        raise ContinuationRefused('plan_already_used')                     # an old plan or review is never replayed
    if review_issued_at > now or now - review_issued_at >= REVIEW_LIFETIME:
        raise ContinuationRefused('review_stale')
    expires = min(_parse(authorization['expires_at']), review_issued_at + REVIEW_LIFETIME, _parse(binding['session_expires_at']))
    if now >= expires:
        raise ContinuationRefused('expired')
    execution = {'authorization_id': binding['authorization_id'], 'environment': binding['environment'], 'generation': binding['deployment_generation'],
                 'stage': stage, 'action': action, 'attempt': attempt, 'commit': binding['commit'],
                 'review_sha256': review_sha256, 'plan_sha256': plan_sha256, 'expires_at': _stamp(expires)}
    fields = dict(chain_id=binding['chain_id'], deployment_generation=binding['deployment_generation'], revision=binding['setup_revision'], stage=stage, attempt=attempt)
    try:
        claims.claim(execution, dict(execution), lambda: now, storage_protection_verified=storage_protection_verified)
    except Exception:
        # The claim is single-use and is never retried. Whether it was written is unknown, or it was already consumed: either way this attempt cannot be
        # authorized again, so it is ended (planned to failed) and the next review, plan and claim use a new attempt.
        _end_attempt(read_state, transition, fields, ('planned',))
        raise ContinuationRefused('claim') from None
    result['claimed'] = True
    try:
        transition(etag, status='authorized', **fields)
    except Exception as exc:
        _settle(read_state, transition, fields, exc, conflict_error)          # returns only if our own transition retry succeeded; otherwise it raises
    return result


def _status(state, stage, attempt):
    history = state['stages'].get(stage, [])
    return history[attempt - 1][-1] if 1 <= attempt <= len(history) else None


def _end_attempt(read_state, transition, fields, from_statuses):
    """Move this attempt to `failed` if it is still in one of `from_statuses`, so a new attempt can start. Best effort: never raises."""
    try:
        state, etag = read_state()
        if _status(state, fields['stage'], fields['attempt']) in from_statuses:
            transition(etag, status='failed', **fields)
    except Exception:
        pass


def _settle(read_state, transition, fields, error, conflict_error):
    """The claim is consumed and the `authorized` transition did not come back. Decide from the actual state; never replay the claim.

    * the state write was definitely refused (a conditional-write conflict) and another writer holds the attempt: we lost the race. Touch nothing.
    * the attempt is still `planned`: our write did not apply. Retry the transition only (not the claim) from a fresh read, up to twice; if it goes through the
      attempt is authorized and the gate returns normally; if it never does, end the attempt so the next one can start, and refuse.
    * the attempt is `authorized` after an ambiguous failure (a lost response): the write may be ours or another writer's and nothing in the state says
      which. Nothing has been applied yet, so end the attempt (authorized to failed) and refuse; a live competitor then fails closed at its own next write.
    * the attempt is past `authorized`: another run took it. Touch nothing."""
    definite = isinstance(error, conflict_error)
    for _ in range(2):
        try:
            state, etag = read_state()
        except Exception:
            raise ContinuationRefused('state_unreadable') from None
        status = _status(state, fields['stage'], fields['attempt'])
        if status == 'planned':
            try:
                transition(etag, status='authorized', **fields)
            except Exception:
                continue
            return                                                            # our own retried transition went through: the claim and the state now agree
        if status == 'authorized':
            if definite:
                raise ContinuationRefused('lost_race')
            _end_attempt(read_state, transition, fields, ('authorized',))
            raise ContinuationRefused('settled_failed_ambiguous_authorization')
        if status in ('applying', 'applied', 'verified'):
            raise ContinuationRefused('attempt_taken')
        raise ContinuationRefused('attempt_not_usable')
    _end_attempt(read_state, transition, fields, ('planned',))
    raise ContinuationRefused('settled_failed_state_unwritable')


def orphans(state):
    """Continuable attempts that were left unfinished (planned, authorized or applying), for a continuation that has proved nothing is live.

    A crash between a consumed claim and the state transition leaves `planned` with a spent claim; a crash during an apply leaves `applying` and the
    environment guard held. Nothing else can finish them: the gate refuses a new review while an attempt is open and a spent claim cannot be taken again."""
    found = []
    for stage in CONTINUABLE:
        history = state['stages'].get(stage, [])
        if history and history[-1][-1] in ('planned', 'authorized', 'applying'):
            found.append({'stage': stage, 'attempt': len(history), 'status': history[-1][-1]})
    return found


def settle_orphans(state, *, liveness_ok, read_state, transition, binding):
    """End each open continuable attempt as `failed`, one conditional write each. Needs `liveness_ok` (bind proved no run is live and the guard is absent)."""
    if liveness_ok is not True:
        raise ContinuationRefused('liveness_unproven')
    ended = []
    for item in orphans(state):
        fields = dict(chain_id=binding['chain_id'], deployment_generation=binding['deployment_generation'], revision=binding['setup_revision'],
                      stage=item['stage'], attempt=item['attempt'])
        fresh, etag = read_state()
        if _status(fresh, item['stage'], item['attempt']) != item['status']:
            raise ContinuationRefused('state_changed_while_settling')
        transition(etag, status='failed', **fields)
        ended.append(item)
    return ended


REVIEWED_STAGES = ('platform', 'mosip')


def settle_unplanned_reviews(state, *, liveness_ok, read_state, transition, binding, review_exists, stages=REVIEWED_STAGES):
    """Record a review that was retained but never planned, so the next review can take the next attempt number.

    A review's evidence is write-once and sits under the NEXT attempt number; the attempt itself is created only by the plan. A plan that never ran (a refused stop rule, a
    lost run) leaves a retained review at that number and the chain state without it, so every later review computes the same number and fails its upload. The truth is that
    the attempt was reviewed and then never planned or applied: it is recorded `planned` then `expired` (two conditional writes), never `failed` by an apply. Needs `liveness_ok`."""
    if liveness_ok is not True:
        raise ContinuationRefused('liveness_unproven')
    ended = []
    for stage in stages:
        fresh, etag = read_state()
        attempts = fresh['stages'].get(stage, [])
        if attempts and attempts[-1][-1] not in ('failed', 'expired'):
            continue                                         # an open attempt is an orphan for `settle_orphans`; a verified or applied one has nothing to settle
        number = len(attempts) + 1
        if not review_exists(stage, number):
            continue
        fields = dict(chain_id=binding['chain_id'], deployment_generation=binding['deployment_generation'], revision=binding['setup_revision'], stage=stage, attempt=number)
        transition(etag, status='planned', **fields)
        fresh, etag = read_state()
        if _status(fresh, stage, number) != 'planned':
            raise ContinuationRefused('state_changed_while_settling')
        transition(etag, status='expired', **fields)
        ended.append({'stage': stage, 'attempt': number, 'recorded': 'reviewed_never_planned'})
    return ended


def classify_platform(state, *, init_status, tfstate_managed, plan_actions):
    """What the continuation may do with the platform stage, from actual evidence. Never `fresh` once anything may have been mutated.

    `init_status`: the platform initialization record for this generation (None, 'started' or 'verified'); `tfstate_managed`: managed resources in the
    platform layer's state; `plan_actions`: the action lists of the managed resources in the continuation's fresh plan against the actual state, or None
    when no plan exists yet. Returns {'class', 'action'} (and `proof_required` for `verify_only`): action is `deploy`, `recover` (verification only, applies nothing), `plan_first`, `none` or `teardown`."""
    attempts = state['stages'].get('platform', [])
    applying = any(set(history) & {'applying', 'applied', 'verified'} for history in attempts)
    mutated = applying or init_status is not None or (isinstance(tfstate_managed, int) and tfstate_managed > 0)
    if tfstate_managed is None or init_status not in (None, 'started', 'verified'):
        return {'class': 'unknown', 'action': 'teardown'}
    if init_status == 'verified':
        return {'class': 'complete', 'action': 'none'}
    if not mutated:
        return {'class': 'fresh', 'action': 'deploy'}
    if plan_actions is None:
        return {'class': 'needs_plan', 'action': 'plan_first'}
    converged = init_status == 'started' and tfstate_managed > 0 and bool(plan_actions) and all(actions == ['no-op'] for actions in plan_actions)
    if converged:
        # ELIGIBLE for the verification-only recovery, not complete: a no-op plan says nothing is left to apply, not that the initialization is sound.
        # The proof is the recovery itself: its verification of the actual outcome must pass and the record's binding must match the current inputs.
        return {'class': 'verify_only', 'action': 'recover', 'proof_required': ['recovery_verification_passes', 'initialization_binding_matches']}
    return {'class': 'partial', 'action': 'teardown'}                      # a half-applied platform has no supported continuation but teardown


def read_only_commit(binding, *, now, chain_id, sha):
    """The commit a read-only check (the workload verification) runs at, under a continuation: the binding's own, which must be this chain's, unexpired and the
    running commit. Nothing is claimed and no state is written; this only replaces `state['revision'] == running commit`, which a continuation at a new commit
    can never satisfy."""
    if _parse(binding['session_expires_at']) <= now:
        raise ContinuationRefused('session_expired')
    if binding.get('chain_id') != chain_id or binding.get('commit') != sha or not isinstance(sha, str) or not re.fullmatch(r'[0-9a-f]{40}', sha):
        raise ContinuationRefused('binding_not_for_this_commit')
    return binding['commit']


SETTLE_ENDS = {'planned': 'expired', 'authorized': 'failed', 'applying': 'failed'}     # what each open teardown state may be ended as
SETTLEABLE = frozenset({'teardown'})     # the platform and MOSIP stages settle through the continuation's own bind; nothing else is left open by a finish


def settle(held, *, now, run_id, actor, authorization, state, ownership, liveness, stage, attempt, read_state, transition):
    """End ONE teardown attempt that a cancelled or lost run left open, by recording it `failed` (`expired` when it never got past `planned`). Judges, then makes one
    conditional write.

    An attempt can be left `applying` (the apply was cancelled), `authorized` (a refusal or a failure after the gate, before the apply started) or `planned` (the apply died
    before its claim: restoring its review failed, for instance). The gate refuses a new teardown plan until the newest attempt is `failed` or `expired`, so any of the three
    would otherwise leave the finish unable to run again. `planned` can only become `expired` and `authorized` or `applying` only `failed` (the chain's own transitions).

    It claims nothing about the resources: `failed` only lets the next teardown start. That teardown is the normal path: the gate needs a fresh review, a fresh
    saved plan and a new single-use claim, and the plan is made against the ACTUAL environment, so whatever the dead apply left is what it plans to destroy.
    Refused unless: the chain is the held one and still owned by it, the caller is the actor who authorized the setup, nothing else is running and no guard is
    held (a retained guard needs the existing reconciliation first), and the named attempt is exactly the newest one and is `applying`."""
    if stage not in SETTLEABLE:
        raise ContinuationRefused('stage_not_settleable')
    if ownership is None or ownership.get('status') == 'released':
        raise ContinuationRefused('not_held')
    if ownership.get('chain_id') != held['chain_id'] or ownership.get('deployment_generation') != held['deployment_generation'] or state['chain_id'] != held['chain_id'] \
            or state['deployment_generation'] != held['deployment_generation']:
        raise ContinuationRefused('live_owner_differs')
    if not isinstance(authorization, dict) or authorization.get('id') != held['chain_id'] or authorization.get('actor') != actor:
        raise ContinuationRefused('not_the_authorizing_actor')
    _check_liveness(liveness, run_id, held['chain_id'].removeprefix('chain-'), now)
    history = state['stages'].get(stage, [])
    if type(attempt) is not int or attempt != len(history) or not history:
        raise ContinuationRefused('attempt_is_not_the_newest')
    was = history[-1][-1]
    if was not in SETTLE_ENDS:
        raise ContinuationRefused('attempt_not_open')
    fresh, etag = read_state()
    if _status(fresh, stage, attempt) != was:
        raise ContinuationRefused('state_changed_while_settling')
    now_status = SETTLE_ENDS[was]
    transition(etag, chain_id=held['chain_id'], deployment_generation=held['deployment_generation'], revision=fresh['revision'], stage=stage, attempt=attempt, status=now_status)
    return {'settled': {'stage': stage, 'attempt': attempt, 'was': was, 'now': now_status}, 'resources_verified_clean': False,
            'next': 'dispatch the DEV finish workflow: a fresh reviewed plan and a new claim; run the inventory to see what remains'}


def finish(held, *, now, ownership, state):
    """What the finish may do. Teardown never needs the session: it needs the held chain and an authorization.

    {'path': 'reviewed_teardown', 'available': True}: the setup authorization is still valid; the DEV finish workflow tears down under it.
    {'path': 'fresh_cleanup_authorization', 'available': True}: it has expired; the normal gate refuses everything under it, so the DEV cleanup workflow must be
    dispatched instead. It mints its own fresh authorization, binds it to the held chain with `bind_cleanup` and tears down under that (teardown only)."""
    if ownership is None or ownership.get('status') == 'released':
        raise ContinuationRefused('not_held')
    if ownership.get('chain_id') != held['chain_id'] or ownership.get('deployment_generation') != held['deployment_generation'] or \
            state['chain_id'] != held['chain_id']:
        raise ContinuationRefused('live_owner_differs')
    if any(history[-1] == 'verified' for history in state['stages'].get('teardown', [])):
        raise ContinuationRefused('already_torn_down')
    if now >= _parse(held['authorization_expires_at']):
        return {'path': 'fresh_cleanup_authorization', 'available': True}
    return {'path': 'reviewed_teardown', 'available': True}

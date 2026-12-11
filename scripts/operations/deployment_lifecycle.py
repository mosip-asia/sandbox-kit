#!/usr/bin/env python3
# Sandbox Kit implementation by Mehul Parmar.
"""`status`, `pause`, `resume`, `verify` and `destroy` for the repository's one deployment, each in its own Actions run.

The deployment is found from the environment's ownership record; nobody supplies a chain ID. `status` reads only. `destroy-check` is the single entry to a destroy:
it establishes that nothing else is working on the deployment, clears what an earlier dead run left (its guard, its open teardown attempt), and writes this run's own
24-hour authorization for the teardown only. The orchestrator's teardown, inventory and release jobs then run under it through the ordinary gate (`chain_gate`).
A paused deployment is destroyed as it is: the teardown disposes of the machines and needs nothing running on them.

The deploy run's authorization is read for identity only: its expiry, actor and commit do not limit a destroy. No retention date or session deadline applies.

Every refusal carries a fixed code and message. Nothing is written by a refused check, except that a proven-dead run's guard may already have been released.
"""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_ownership
import chain_stage_interface
import chain_state_store
import deployment_store
import kit_environments as ke
import verification_record

OPERATION_LIFETIME = dt.timedelta(hours=24)             # one run's work; a later run creates its own
DESTROY_STAGES = {'teardown': ['plan', 'teardown']}
OPERATION_STAGES = {'pause': {'pause': ['plan', 'pause']},
                    'resume': {'resume': ['plan', 'resume']},
                    'verify': {}}                       # `verify` runs no stage of its own
ORCHESTRATOR_PATH = '.github/workflows/sandbox-kit-orchestrator.yml'
# How an open teardown attempt of a dead run is ended, so that a new reviewed attempt may start. `applied` is open too: the survivor audit did not record `verified`.
OPEN_ENDS = {'planned': 'expired', 'authorized': 'failed', 'applying': 'failed', 'applied': 'failed'}
MUTATED = frozenset({'applying', 'applied', 'verified'})
MESSAGES = {
    'configuration': 'The environment, repository or branch differs from the registered configuration.',
    'confirmation': 'To destroy, the confirmation must be exactly the environment ID.',
    'operation': 'Not an operation of this check.',
    'actor': 'This operator is not authorized for this repository.',
    'deployment_records_differ': 'The ownership record, chain state and deployment authorization do not describe one deployment.',
    'liveness_unproven': 'The list of workflow runs could not be shown to be real.',
    'deployment_run_live': 'The run that created this deployment has not ended. Cancel it or wait for it.',
    'another_run_live': 'Another workflow run of this repository is in progress or waiting. Wait for it to end or cancel it, then dispatch destroy again.',
    'rerun': 'This operation is not re-run. Dispatch it again; it picks up where the last one stopped.',
    'nothing_deployed': 'Nothing is deployed for this environment.',
    'not_deployed': 'The deployment was never verified complete, or its teardown has started applying. Only destroy is available.',
    'not_running': 'The hosts are not all running. Resume the deployment, then verify.',
    'already_paused': 'The environment is already paused.',
    'already_running': 'The environment is already running.',
    'no_verification_review': 'The retained MOSIP review needed to verify could not be established.',
    'no_capacity_review': 'The retained capacity review needed to build the teardown could not be established.',
    'public_entry_not_configured': 'This environment must select Register ID and IAM public access before publication can be retried.',
    'guard_held': 'An environment guard is held and its owner could not be proven dead.',
    'state_lock_held': 'A Terraform state lock exists without a provable owner. It needs a reviewed manual reconciliation.',
}


class LifecycleRefused(ValueError):
    """Carries a fixed code."""
    def __init__(self, code):
        super().__init__(MESSAGES[code])
        self.code = code


def _stores(store, environment):
    return (store.client, store.bucket, store.account_id, store.kms_key_arn, environment), {'storage_protection_verifier': store.storage_protection_verifier}


def read_deployment(environment, store):
    """{'deployment': 'none'|'released'|'held', ...}. A held deployment carries its ownership, chain state, state store and original authorization."""
    common, verifier = _stores(store, environment)
    owner = chain_ownership.ChainOwnership(*common, **verifier).read_if_present()
    if owner is None:
        return {'deployment': 'none'}
    if owner.get('status') == 'released':
        return {'deployment': 'released', 'chain_id': owner['chain_id']}
    chain_id = owner['chain_id']
    chain = chain_state_store.ChainStateStore(*common, chain_id, **verifier)
    state = chain.read_if_present()          # None when the deploy run died between taking ownership and creating the state: nothing was applied
    record = store.read(chain_id)[0]
    if ((state is not None and (state['chain_id'] != chain_id or state['environment'] != environment or
                                state['deployment_generation'] != owner['deployment_generation'] or state['revision'] != owner['revision'])) or
            owner['authorization_id'] != chain_id or record.get('id') != chain_id or record.get('commit') != owner['revision']):
        raise LifecycleRefused('deployment_records_differ')
    return {'deployment': 'held', 'chain_id': chain_id, 'owner': owner, 'state': state, 'chain': chain, 'record': record}


def power(instances):
    """'running', 'stopped', 'mixed', 'changing' (a host is starting or stopping) or 'none' from the live instance states of the environment's own hosts."""
    found = set(instances)
    if not found:
        return 'none'
    if found & {'pending', 'stopping'}:
        return 'changing'
    return found.pop() if len(found) == 1 and found <= {'running', 'stopped'} else 'mixed'


def torn_down(state):
    return any(history[-1] == 'verified' for history in state['stages'].get('teardown', []))


def teardown_started(state):
    """Whether any teardown attempt reached its apply. A destroy that was cancelled or failed before that changed nothing, and the deployment stays usable."""
    return any(set(history) & MUTATED for history in state['stages'].get('teardown', []))


def mutated(state):
    return any(set(history) & MUTATED for attempts in state['stages'].values() for history in attempts)


def _live(runs, chain_id):
    """`blocking` is every run that may be working on the deployment: any in progress, and any waiting run of another workflow (those are outside the teardown
    queue, so one could start in the middle of a destroy). A waiting orchestrator run either waits its turn in that queue or is refused by ownership."""
    own = chain_id.removeprefix('chain-')
    return {'deployment_run': any(str(row['id']) == own for row in runs),
            'in_progress': sorted(str(row['id']) for row in runs if row['status'] == 'in_progress'),
            'blocking': sorted(str(row['id']) for row in runs
                               if row['status'] == 'in_progress' or str(row.get('path', '')).split('@')[0] != ORCHESTRATOR_PATH)}


def _checks(environment, found, store, hosts, completed):
    """Whether the workload verification describes the environment as it is now. A completed deploy is history; only a record made since the
    last power change, on the hosts as they last started, is current."""
    state = found['state']
    live_hosts = hosts() if state is not None else []
    checks = {kind: ({'state': 'not run'} if state is None else
                     verification_record.assess(verification_record.latest(environment, found['chain_id'], kind, store=store), state, live_hosts))
              for kind in verification_record.KINDS}
    states = [checks[kind]['state'] for kind in verification_record.KINDS]
    verified = completed and states == ['passed']
    if not completed:
        summary = 'incomplete'
    elif verified:
        summary = 'current: workload verification passed'
    elif 'hosts not running' in states:
        summary = 'not current: the hosts are not running'
    elif 'failed' in states:
        summary = 'retained, not fully verified: the latest check failed'
    elif 'incomplete' in states:
        summary = 'retained, not fully verified: the latest check did not finish'
    else:
        summary = 'retained, not verified since the hosts last changed' if 'stale' in states else 'retained, not fully verified'
    return {'checks': checks, 'deployment_verified': verified, 'verification': summary}


def status(environment, *, store, collectors, instances, hosts, run_id=None):
    """What exists, whether it is running, what may be done next. Reads only; anything that cannot be read is reported as an error, never as absent."""
    found = read_deployment(environment, store)
    result = {'environment': environment, 'deployment': found['deployment'], 'chain_id': found.get('chain_id'),
              'power': power(instances()), 'guard_present': collectors.guard_present(), 'state_locks': collectors.state_locks(),
              'retention_date': None, 'next': []}
    if found['deployment'] != 'held':
        result['next'] = ['start', 'deploy']             # either is refused while another registered environment is deployed
        return result
    state, record = found['state'], found['record']
    live = _live(collectors.list_runs(), found['chain_id'])
    held = deployment_store.DevStore(*_stores(store, environment)[0], store.storage_protection_verifier)
    kept = deployment_store._listed(store, held._key('holds', found['chain_id']))
    owner = found['owner']
    completed = bool(state is not None and not live['deployment_run'] and not teardown_started(state) and
                     state['stages'].get('mosip') and state['stages']['mosip'][-1][-1] == 'verified')
    result.update(deployment_complete=completed, **_checks(environment, found, store, hosts, completed))
    result.update(deployment_generation=owner['deployment_generation'], deployed_revision=owner['revision'], chain_state_present=state is not None,
                  stages={} if state is None else {name: attempts[-1][-1] for name, attempts in sorted(state['stages'].items())},
                  development_hold_recorded=kept, deploy_run_live=live['deployment_run'], other_runs=[r for r in live['blocking'] if r != run_id],
                  teardown_verified=state is not None and torn_down(state), deploy_authorization_expires_at=record['expires_at'])
    if live['deployment_run']:
        result['next'] = ['status', 'cancel']
    elif result['other_runs']:
        result['next'] = ['status']                      # destroy refuses while another run may be working on the deployment
    elif result['state_locks'] and not result['guard_present']:
        result['next'] = ['status']                      # a lock nobody can be shown to own: destroy refuses until it is reconciled by hand
    elif result['power'] == 'changing':
        result['next'] = ['status', 'destroy']           # pause and resume wait for the hosts to settle; destroy does not need them to
    elif not completed or result['power'] == 'none':
        result['next'] = ['destroy']                     # nothing to pause, resume or check
    else:
        result['next'] = {'running': ['pause', 'verify', 'destroy'], 'stopped': ['resume', 'destroy']}.get(result['power'], ['pause', 'resume', 'destroy'])
    return result


def settle_open(environment, found, store, stage):
    """End the attempt of `stage` that a dead run left open, and burn an attempt number whose plan evidence was uploaded without the state being recorded. The caller
    has already established that nothing else is running and no guard is held. Each change is one conditional write."""
    chain, chain_id = found['chain'], found['chain_id']

    def attempts():
        return chain.read()[0]['stages'].get(stage, [])

    def move(status):
        state, etag, _ = chain.read()
        history = state['stages'].get(stage, [])
        number = len(history) + 1 if status == 'planned' else len(history)
        chain.transition(etag, chain_id=chain_id, deployment_generation=state['deployment_generation'], revision=state['revision'],
                         stage=stage, attempt=number, status=status)

    settled = []
    history = attempts()
    if history and history[-1][-1] not in chain_state_store.ended(stage) and history[-1][-1] in OPEN_ENDS:
        was = history[-1][-1]
        move(OPEN_ENDS[was])
        settled.append({'attempt': len(history), 'was': was, 'now': OPEN_ENDS[was]})
    history = attempts()
    following = len(history) + 1
    if stage != 'public-intent' and (not history or history[-1][-1] in chain_state_store.ended(stage)):   # an intent record uploads no plan evidence
        prefix = chain_stage_interface.evidence_prefix(environment, chain_id, stage, 'plan', following)
        page = store.client.list_object_versions(Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Prefix=prefix)
        if any(str(row.get('Key', '')).startswith(prefix) for kind in ('Versions', 'DeleteMarkers') for row in page.get(kind, [])):
            move('planned')
            move('expired')
            settled.append({'attempt': following, 'was': 'evidence_without_state', 'now': 'expired'})
    return settled


def operation_authorization(environment, config, *, stages, run_id, actions, now, config_path=None):
    """This run's own write-once authorization for one later operation: `stages` and nothing else, for this actor and commit, for 24 hours."""
    registered = ke.environment(environment, config)
    record = dispatch.build_authorization(
        environment=environment, lifecycle_scope='rehearsal-and-teardown' if 'teardown' in stages else 'deploy-and-verify', actor=actions['actor'],
        repository=actions['repository'], ref=actions['ref'], commit=actions['sha'], run_id=run_id,
        config_bytes=Path(config_path or KIT / 'sandbox-kit.config.json').read_bytes(), lock_digests=dispatch._lock_digests(KIT), profile=registered['profile'],
        capabilities=dispatch._capabilities(environment, config), now=now)
    record.update(stages={stage: list(allowed) for stage, allowed in stages.items()},
                  expires_at=(now + OPERATION_LIFETIME).astimezone(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z'))
    return record


def public_entry_selected(environment, config):
    apps = ke.selected_public_applications(environment, config)
    return (ke.environment(environment, config)['profile'] in ('rdi-reference', 'hackathon') and len(apps) == 2 and
            set(apps) == {'register-id', 'iam'})


def public_entry_attempted(state):
    return bool(state['stages'].get('public-entry'))


def public_entry_intended(state):
    """Whether the operator last asked for the entry to be public. Each recorded intent is one attempt of the `public-intent` stage: one
    that ended `verified` is a publication, one that ended `applied` a withdrawal, and only the newest counts. `pause` records nothing,
    so `resume` brings back what the operator last published. A chain that never recorded an intent keeps the earlier rule (any attempt)."""
    # Only an attempt that ended `verified` or `applied` is a decision; one left half-written by a dead run is ignored.
    decisions = [attempt[-1] for attempt in state['stages'].get('public-intent') or [] if attempt and attempt[-1] in ('verified', 'applied')]
    if decisions:
        return decisions[-1] == 'verified'
    # No recorded intent: the earlier rule (any attempt). A publish that failed and was removed records a withdrawal, so it is not brought back.
    return public_entry_attempted(state)


def record_public_intent(chain, intent):
    """Append the operator's newest publication intent (`published` or `withdrawn`) to the chain state, one conditional write per step."""
    if intent not in ('published', 'withdrawn'):
        raise ValueError('Unknown publication intent')
    steps = ['planned', 'authorized', 'applying', 'applied'] + (['verified'] if intent == 'published' else [])
    state, _, _ = chain.read()
    number = len(state['stages'].get('public-intent', [])) + 1
    for status in steps:
        state, etag, _ = chain.read()
        chain.transition(etag, chain_id=state['chain_id'], deployment_generation=state['deployment_generation'], revision=state['revision'],
                         stage='public-intent', attempt=number, status=status)


def _checked_deployment(environment, *, run_id, actions, event, config, store):
    """The dispatch is this repository's, for a registered environment, by an authorized operator. Returns (dispatch context, deployment)."""
    if (environment not in config.get('environments', {}) or actions.get('repository') != config['github']['repository'] or
            actions.get('ref') != 'refs/heads/' + config['github']['branch']):
        raise LifecycleRefused('configuration')
    try:
        context = dispatch._context(config, actions, event)
    except Exception:
        raise LifecycleRefused('actor') from None
    return context, read_deployment(environment, store)


def _require_idle(found, run_id, collectors, reconcile_guard, needs_state_unlocked=True):
    """Nothing else may be working on the deployment; what a proven-dead run left is released. Raises, or returns having changed at most that guard."""
    live = _live(collectors.list_runs(), found['chain_id'])
    if run_id not in live['in_progress']:
        raise LifecycleRefused('liveness_unproven')          # a real listing shows at least this run
    if live['deployment_run']:
        raise LifecycleRefused('deployment_run_live')
    if [other for other in live['blocking'] if other != run_id]:
        raise LifecycleRefused('another_run_live')
    if collectors.guard_present():
        try:
            reconcile_guard()
        except Exception:
            raise LifecycleRefused('guard_held') from None
        if collectors.guard_present():
            raise LifecycleRefused('guard_held')
    if needs_state_unlocked and collectors.state_locks():
        raise LifecycleRefused('state_lock_held')


def verification_inputs(state, read_json):
    """The retained MOSIP attempt and the digests the verification job takes, from the chain's own retained evidence."""
    history = state['stages'].get('mosip', [])
    manifest = read_json('mosip', 'plan', len(history)) if history else None
    files = (manifest or {}).get('files', {})
    review, bundle = (files.get(name, {}).get('sha256') for name in ('stage.json', 'bundle.tar'))
    if not review or not bundle:
        raise LifecycleRefused('no_verification_review')
    return {'mosip_attempt': len(history), 'mosip_review_sha256': review, 'mosip_bundle_sha256': bundle}


def operation_check(environment, operation, *, run_id, actions, event, config, store, collectors, instances, reconcile_guard, read_json_for, now,
                    config_path=None, retry_public_entry=False):
    """Everything `pause`, `resume` or `verify` needs before its first job: a completed deployment nothing else is working on. What a dead run left open is ended and
    this run gets its own 24-hour authorization for that operation only. Verify authorizes public entry only when retry is explicitly requested."""
    if operation not in OPERATION_STAGES or (retry_public_entry and operation != 'verify'):
        raise LifecycleRefused('operation')
    context, found = _checked_deployment(environment, run_id=run_id, actions=actions, event=event, config=config, store=store)
    public_selected = public_entry_selected(environment, config)
    if retry_public_entry and not public_selected:
        raise LifecycleRefused('public_entry_not_configured')
    if found['deployment'] != 'held':
        raise LifecycleRefused('nothing_deployed')
    state = found['state']
    if (state is None or teardown_started(state) or not state['stages'].get('mosip') or state['stages']['mosip'][-1][-1] != 'verified'):
        raise LifecycleRefused('not_deployed')
    _require_idle(found, run_id, collectors, reconcile_guard)
    if operation in ('pause', 'resume'):
        current_power = power(instances())
        if operation == 'pause' and current_power == 'stopped':
            raise LifecycleRefused('already_paused')
        if operation == 'resume' and current_power == 'running':
            raise LifecycleRefused('already_running')
    result = {'chain_id': found['chain_id'], 'authorization_id': '', 'mosip_attempt': '', 'mosip_review_sha256': '', 'mosip_bundle_sha256': '',
              'capacity_review_sha256': '', 'capacity_attempt': '', 'hosts_attempt': '', 'public_entry_enabled': False, 'settled': []}
    if operation == 'verify' and power(instances()) != 'running':
        raise LifecycleRefused('not_running')
    if operation in ('verify', 'resume'):                                             # these end with the workload verification
        result.update(verification_inputs(state, read_json_for(found['chain_id'])))
    stages = dict(OPERATION_STAGES[operation])
    if public_selected and (retry_public_entry or (operation == 'pause' and public_entry_attempted(state)) or
                            (operation == 'resume' and public_entry_intended(state))):
        try:
            capacity = deployment_store.resolve(state, read_json_for(found['chain_id']), collectors.capacity_review_retained, ('capacity',))
        except deployment_store.DevPathError:
            raise LifecycleRefused('no_capacity_review') from None
        hosts_attempt = len(state['stages'].get('hosts', []))
        if not hosts_attempt:
            raise LifecycleRefused('no_capacity_review')
        result.update(capacity_review_sha256=capacity['bundle_sha256'], capacity_attempt=capacity['attempts']['capacity'],
                      hosts_attempt=hosts_attempt, public_entry_enabled=True)
        stages['public-entry'] = ['cleanup', 'plan'] if operation == 'pause' else ['cleanup', 'deploy', 'plan']
    authorization = None
    if stages:                                                                        # `verify` runs no stage, so it has nothing to authorize
        authorization = operation_authorization(environment, config, stages=stages, run_id=run_id, actions=actions, now=now,
                                                config_path=config_path)
        store.create(authorization, context, now)
    settle_public = public_selected and (retry_public_entry or operation in ('pause', 'resume'))
    for stage in ('pause', 'resume', 'vpn-journey') + (('public-entry', 'public-intent') if settle_public else ()):   # vpn-journey: only an old state can still hold one open
        result['settled'] += settle_open(environment, found, store, stage)
    result['authorization_id'] = authorization['id'] if authorization else ''
    return result


def destroy_check(environment, *, confirm, run_id, actions, event, config, store, collectors, reconcile_guard, read_json_for, now, config_path=None):
    """Everything a destroy needs before its first teardown job. Returns {deployment, chain_id, authorization_id, teardown, release, bundle_sha256, settled}."""
    if (environment not in config.get('environments', {}) or actions.get('repository') != config['github']['repository'] or
            actions.get('ref') != 'refs/heads/' + config['github']['branch']):
        raise LifecycleRefused('configuration')
    if confirm != environment:
        raise LifecycleRefused('confirmation')
    context, found = _checked_deployment(environment, run_id=run_id, actions=actions, event=event, config=config, store=store)
    nothing = {'deployment': found['deployment'], 'chain_id': found.get('chain_id', ''), 'authorization_id': '', 'teardown': False, 'release': False,
               'bundle_sha256': '', 'capacity_attempt': '', 'public_entry_enabled': False, 'settled': []}
    if found['deployment'] != 'held':
        return nothing
    state = found['state']
    _require_idle(found, run_id, collectors, reconcile_guard, needs_state_unlocked=False)
    teardown = state is not None and mutated(state) and not torn_down(state)
    bundle = ''
    if teardown:
        try:
            bundle = deployment_store.resolve(state, read_json_for(found['chain_id']), collectors.capacity_review_retained, ('capacity',))['bundle_sha256']
        except deployment_store.DevPathError:
            raise LifecycleRefused('no_capacity_review') from None
    if collectors.state_locks():
        raise LifecycleRefused('state_lock_held')
    stages = dict(DESTROY_STAGES)
    if teardown and public_entry_selected(environment, config) and public_entry_attempted(state):
        stages['public-entry'] = ['cleanup', 'plan']
    authorization = operation_authorization(environment, config, stages=stages, run_id=run_id, actions=actions, now=now, config_path=config_path)
    store.create(authorization, context, now)
    if state is None:
        # Finish what the dead deploy run started, with the values it took ownership under, so the ordinary release can record the end of this chain.
        found['chain'].create(found['chain_id'], found['owner']['deployment_generation'], found['owner']['revision'])
    settled = settle_open(environment, found, store, 'teardown') if teardown else []
    if teardown and public_entry_selected(environment, config):
        settled += settle_open(environment, found, store, 'public-entry')
    return {'deployment': 'held', 'chain_id': found['chain_id'], 'authorization_id': authorization['id'], 'teardown': teardown, 'release': True,
            'bundle_sha256': bundle, 'capacity_attempt': len(state['stages'].get('capacity', [])) if teardown else '',
            'public_entry_enabled': teardown and 'public-entry' in stages, 'settled': settled}


def instance_reader(environment, config):
    hosts = verification_record.host_reader(environment, config)
    return lambda: [state for _, state, _ in hosts()]


def _dispatch(env):
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'), 'sha': env.get('GITHUB_SHA'),
               'event_name': env.get('GITHUB_EVENT_NAME'), 'actor': env.get('GITHUB_ACTOR'), 'actor_id': env.get('GITHUB_ACTOR_ID'),
               'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    return env['GITHUB_RUN_ID'], actions, json.loads(Path(env['GITHUB_EVENT_PATH']).read_text())


def stored_certificate_expiries(environment, config, store):
    """Read public certificate metadata only; this does not inspect the certificate served by a host."""
    import tls_store
    profile = config['environments'][environment]['profile']
    result = {}
    for cluster in tls_store.CLUSTERS.get(profile, ()):
        try:
            response = store.client.get_object(Bucket=store.bucket, ExpectedBucketOwner=store.account_id,
                                               Key=tls_store.key(environment, cluster, 'crt'))
            stream = response['Body']
            try:
                cert = stream.read(1024 * 1024 + 1)
            finally:
                if hasattr(stream, 'close'):
                    stream.close()
            if not cert or len(cert) > 1024 * 1024:
                raise ValueError('invalid certificate size')
            result[cluster] = tls_store.not_after(cert).isoformat(timespec='seconds').replace('+00:00', 'Z')
        except Exception:
            # Optional metadata must not turn an otherwise useful status into a failure.
            result[cluster] = None
    return result


def status_summary(result):
    lines = ['## Deployment status: %s' % result['environment'], '',
             '- Deployment: **%s**%s' % (result['deployment'], (' (%s)' % result['chain_id']) if result.get('chain_id') else ''),
             '- Hosts: **%s**' % result['power'],
             '- Environment guard: %s. State locks: %s.' % ('held' if result['guard_present'] else 'none', ', '.join(result['state_locks']) or 'none')]
    if result['deployment'] == 'held':
        lines += ['- Deployed from commit `%s`, generation `%s`' % (result['deployed_revision'], result['deployment_generation']),
                  '- Stages: ' + (', '.join('%s %s' % item for item in result['stages'].items()) or
                                  ('none' if result['chain_state_present'] else 'ownership is held but no chain state exists; nothing was applied')),
                  '- Deploy: %s.' % ('completed' if result['deployment_complete'] else 'not complete'),
                  '- Verification (recorded checks, not live health): **%s**.' % (result['verification'] if result['deployment_verified'] else result['verification'].upper()),
                  *['  - %s: %s%s' % (kind, check['state'], (' (%s in run %s, %s)' % (check['outcome'], check['run_id'], check['recorded_at']))
                                      if 'run_id' in check else '') for kind, check in result['checks'].items()],
                  '- Deploy run still live: %s. Teardown verified: %s.' % tuple('yes' if result[name] else 'no' for name in ('deploy_run_live', 'teardown_verified')),
                  '- Other runs that block `destroy` now: %s' % (', '.join(result['other_runs']) or 'none'),
                  '- The deploy authorization expires %s. That does not limit `destroy`.' % result['deploy_authorization_expires_at']]
    if result['deployment'] == 'held':
        if 'stored_certificates' in result:
            certificates = result['stored_certificates']
            values = ', '.join('%s: %s' % (cluster, expiry or 'unavailable') for cluster, expiry in sorted(certificates.items())) or 'unavailable'
            lines.append('- Stored TLS certificate expiry (not checked on live endpoints): %s.' % values)
        lines.append('- Personal VPN peers: use **Sandbox Kit personal VPN access** with `list` for live devices and expiry.')
        lines.append('- Register-id: use **Sandbox Kit application update** with `status` for its separate application check.')
    lines += ['- Retention date: none recorded; nothing is destroyed automatically.', '- Available next: ' + ', '.join('`%s`' % n for n in result['next']), '']
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('status', 'destroy-check', 'operation-check', 'owner'))
    parser.add_argument('--operation', default='')
    parser.add_argument('--environment', required=True)
    parser.add_argument('--confirm', default='')
    parser.add_argument('--retry-public-entry', action='store_true')
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    try:
        config = ke.load()
        if args.environment not in config.get('environments', {}) or ke.check(config, only_environment=args.environment):
            raise LifecycleRefused('configuration')
        store = dispatch.authorization_store(args.environment, config)
        if args.command == 'owner':                      # chain_start's question about another registered environment: is it deployed?
            common, verifier = _stores(store, args.environment)
            record = chain_ownership.ChainOwnership(*common, **verifier).read_if_present()
            found = 'none' if record is None else 'released' if record.get('status') == 'released' else 'held'
            print(json.dumps({'environment': args.environment, 'deployment': found}, sort_keys=True))
            return 0
        collectors = deployment_store._Collectors(store, args.environment, config)
        instances = instance_reader(args.environment, config)
        if args.command == 'status':
            result = status(args.environment, store=store, collectors=collectors, instances=instances,
                            hosts=verification_record.host_reader(args.environment, config), run_id=env.get('GITHUB_RUN_ID'))
            if result['deployment'] == 'held':
                try:
                    result['stored_certificates'] = stored_certificate_expiries(args.environment, config, store)
                except Exception:
                    result['stored_certificates'] = {}
            summary = status_summary(result)
        elif args.command == 'operation-check':
            if env.get('GITHUB_RUN_ATTEMPT', '1') != '1':
                raise LifecycleRefused('rerun')
            import guard_reconcile
            run_id, actions, event = _dispatch(env)
            result = operation_check(
                args.environment, args.operation, run_id=run_id, actions=actions, event=event, config=config, store=store, collectors=collectors,
                instances=instances, reconcile_guard=lambda: guard_reconcile.reconcile_dead_owner(args.environment, int(run_id)),
                read_json_for=lambda chain_id: deployment_store.evidence_reader(store, args.environment, chain_id), now=dt.datetime.now(dt.timezone.utc),
                retry_public_entry=args.retry_public_entry)
            summary = ('## %s: %s\n\n- Nothing else is working on the deployment.\n- Attempts of dead runs ended: %d\n%s' % (
                args.operation, result['chain_id'], len(result['settled']),
                ('- Authorization `%s`, 24 hours, %s only.\n' % (result['authorization_id'], args.operation)) if result['authorization_id'] else ''))
            output = env.get('GITHUB_OUTPUT')
            if output:
                with open(output, 'a', encoding='utf-8') as stream:
                    for name in ('chain_id', 'authorization_id', 'mosip_attempt', 'mosip_review_sha256', 'mosip_bundle_sha256',
                                 'capacity_review_sha256', 'capacity_attempt', 'hosts_attempt'):
                        stream.write('%s=%s\n' % (name, result[name]))
                    stream.write('public_entry_enabled=%s\n' % str(result['public_entry_enabled']).lower())
        else:
            if env.get('GITHUB_RUN_ATTEMPT', '1') != '1':
                raise LifecycleRefused('rerun')
            import guard_reconcile
            run_id, actions, event = _dispatch(env)
            result = destroy_check(
                args.environment, confirm=args.confirm, run_id=run_id, actions=actions, event=event, config=config, store=store, collectors=collectors,
                reconcile_guard=lambda: guard_reconcile.reconcile_dead_owner(args.environment, int(run_id)),
                read_json_for=lambda chain_id: deployment_store.evidence_reader(store, args.environment, chain_id),
                now=dt.datetime.now(dt.timezone.utc))
            if result['deployment'] != 'held':
                summary = '## Destroy: nothing is deployed\n\nThe environment is `%s`; no teardown or release runs.\n' % result['deployment']
            else:
                summary = ('## Destroy: %s\n\n- Teardown needed: %s\n- Attempts of dead runs ended: %d\n- Authorization `%s`, 24 hours, teardown only.\n'
                           % (result['chain_id'], 'yes' if result['teardown'] else 'no (already torn down, or nothing was ever applied)',
                              len(result['settled']), result['authorization_id']))
            output = env.get('GITHUB_OUTPUT')
            if output:
                with open(output, 'a', encoding='utf-8') as stream:
                    for name in ('chain_id', 'authorization_id', 'bundle_sha256', 'capacity_attempt'):
                        stream.write('%s=%s\n' % (name, result[name]))
                    for name in ('teardown', 'release', 'public_entry_enabled'):
                        stream.write('%s=%s\n' % (name, str(result[name]).lower()))
    except LifecycleRefused as refusal:
        parser.error('Refused (%s): %s' % (refusal.code, refusal))
    except Exception as failure:
        parser.error('Failed closed (%s). Nothing is reported as absent.' % type(failure).__name__)
    print(json.dumps(result, sort_keys=True))
    path = env.get('GITHUB_STEP_SUMMARY')
    if path:
        with open(path, 'a', encoding='utf-8') as stream:
            stream.write(summary)
    return 0


if __name__ == '__main__':
    sys.exit(main())

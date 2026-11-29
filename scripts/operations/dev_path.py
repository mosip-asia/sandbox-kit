#!/usr/bin/env python3
"""The wiring of the narrow RDI development path around `dev_continuation`: store-backed hold and binding records, the digests they are judged against, the
liveness snapshot, the platform-mode decision, and the `hold`, `bind` and `finish-check` commands the opt-in workflows call.

Opt-in only. Nothing here runs unless a workflow dispatched with the development inputs calls it; the normal chain never imports this module (chain_gate loads it
lazily, and only when KIT_CONTINUATION_AUTHORIZATION_ID is set).

Records (SSE-KMS, written once with If-None-Match, under `environments/<env>/dev-path/`): `holds/<chain id>.json` and `bindings/<authorization id>.json`. A record
that exists is never replaced; a second writer of the same key fails and learns nothing it can use.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import dev_continuation as dc
from deployment_store import (CAPACITY_PLAN_FIELDS, DevPathError, DevStore, _Collectors, _canonical, _listed, _review_bytes, capacity_review_digest,
                              error_code, evidence_reader, resolve as _resolve)

ARN = re.compile(r'arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[a-zA-Z0-9-]+\Z')
CHAIN = re.compile(r'chain-[0-9]{1,20}\Z')
SHA256_HEX = re.compile(r'[0-9a-f]{64}\Z')
OUTPUT_ACTIONS = ('plan', 'deploy')                  # the retained outputs later stages read; each stage's latest attempt
INFRASTRUCTURE_FOLDERS = ('foundation-hosts', 'foundation-storage', 'host-contract', 'environment-contract')
INFRASTRUCTURE_FILES = ('terraform/layers/machines/main.tf', 'terraform/layers/machines/.terraform.lock.hcl',
                        'terraform/os-package-lock.json', 'terraform/os-package-payloads.json')
PLATFORM_RECOVERIES = ('none', 'completion')         # `verify-only` is not wired: a flagless review carries no interrupted-record binding, so teardown is the fallback


def _stamp(value):
    return value.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def retained_outputs(read_json, state):
    """{stage: {'<action>/<file>': sha256}} for the preserved stages' latest attempts. `read_json(stage, action, attempt)` returns the retained manifest
    (`output-evidence.json`) or None. A stage with no retained output at all is refused: its later readers would have nothing."""
    outputs = {}
    for stage in dc.PRESERVED:
        history = state['stages'].get(stage)
        if not history:
            raise DevPathError('earlier_stage_not_applied')
        found = {}
        for action in OUTPUT_ACTIONS:
            manifest = read_json(stage, action, len(history))
            if manifest is None:
                continue
            for name, entry in manifest['files'].items():
                found['%s/%s' % (action, name)] = entry['sha256']
            found['%s/output-evidence.json' % action] = hashlib.sha256(_canonical(manifest)).hexdigest()
        if not found:
            raise DevPathError('no_retained_output')
        outputs[stage] = found
    return outputs


def preserved_inputs_digest(root, environment_entry):
    """What defines the preserved infrastructure: the environment's registered entry, the hosts, storage and environment modules, the machines layer and the
    OS package lock. A change to the platform or MOSIP sources, or to this path's own scripts, is not in it: that is the fix a continuation exists for."""
    root = Path(root)
    paths = [p for folder in INFRASTRUCTURE_FOLDERS for p in (root / 'terraform/modules' / folder).glob('*.tf')]
    paths += [root / name for name in INFRASTRUCTURE_FILES]
    parts = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths)}
    if not parts:
        raise DevPathError('no_infrastructure_inputs')
    parts['environment'] = hashlib.sha256(_canonical(environment_entry)).hexdigest()
    return hashlib.sha256(_canonical(parts)).hexdigest()


def resolve_stages(held):
    """The stages whose retained attempts a finish or cleanup resolves: the continuation hold's preserved stages, or, for a COMPLETE selection-profile hold (no Observation or
    Rancher stage ever exists there), capacity and hosts. Found before the first selection-profile finish: `resolve` asked for observation and rancher and failed with a KeyError,
    so neither the DEV finish nor the DEV cleanup could tear the held environment down."""
    return ('capacity', 'hosts') if held.get('kind') == 'complete' else dc.PRESERVED


def resolve(state, read_json, review_retained=None, stages=None):
    """The shared resolution (deployment_store.resolve), over the DEV hold's preserved stages unless stated."""
    return _resolve(state, read_json, review_retained, dc.PRESERVED if stages is None else stages)


def liveness_snapshot(run_id, setup_run_id, list_runs, get_run, guard_present, now):
    """The point-in-time evidence `dc.bind` judges. `list_runs()` returns [{'id', 'status'}] for every run of this repository that is not completed (queued,
    in progress, waiting, pending, requested); `get_run(id)` returns one run's status; `guard_present()` says whether the environment guard object exists."""
    runs = list(list_runs())
    return {'runs': [{'id': str(r['id']), 'status': r['status']} for r in runs],
            'setup_run': {'id': str(setup_run_id), 'status': get_run(setup_run_id)}, 'guard_present': bool(guard_present()), 'observed_at': _stamp(now)}


def platform_facts(state):
    """(init_status, tfstate_managed) for `platform_mode`, from this chain's own recorded platform attempts.

    The earlier version read them from S3: it listed the initialization records of every cluster generation and counted the platform layer's Terraform resources. Neither works
    on the real store: the role cannot list versions in the state bucket (AccessDenied); the records of earlier chains' clusters stay there (more than one platform record);
    and the Observation stage applies into the same platform layer, so its resources made every held chain look touched. The chain state is the record of what this chain
    began: a platform attempt writes `applying` before it mutates anything, so no such attempt means a fresh platform. What the platform really contains is proved later,
    at review and plan time, which read the live cluster and plan against the actual state (and the completion review reads the initialization record by cluster generation)."""
    history = state['stages'].get('platform', [])
    if not any('applying' in attempt for attempt in history):
        return None, 0
    return ('verified' if history[-1][-1] in ('applied', 'verified') else 'started'), 1


def platform_mode(state, *, init_status, tfstate_managed, recovery, start_at='platform'):
    """Which platform path this continuation takes, decided from actual evidence BEFORE the review (the review carries the recovery flag).

    `recovery` is the operator's explicit choice (`none`, `completion`). Returns {'class', 'review_flag', 'apply_action'} or refuses: a fresh
    platform takes no recovery choice, a touched platform takes exactly one, and an unknown or complete one takes none (teardown, or nothing to do)."""
    if recovery not in PLATFORM_RECOVERIES:
        raise DevPathError('bad_recovery_choice')
    if start_at not in ('platform', 'mosip'):
        raise DevPathError('bad_start_at')
    verdict = dc.classify_platform(state, init_status=init_status, tfstate_managed=tfstate_managed, plan_actions=None)
    kind = verdict['class']
    if start_at == 'mosip':
        # Starting at MOSIP skips the platform: it must already be complete in actual state (a verified initialization record), and takes no recovery choice.
        if kind != 'complete' or recovery != 'none':
            raise DevPathError('platform_not_complete_for_a_mosip_start')
        return {'class': 'complete', 'review_flag': None, 'apply_action': None}
    if kind == 'fresh':
        if recovery != 'none':
            raise DevPathError('recovery_not_applicable_to_a_fresh_platform')
        return {'class': 'fresh', 'review_flag': None, 'apply_action': 'deploy'}
    if kind == 'needs_plan':
        if recovery == 'none':
            raise DevPathError('platform_touched_a_recovery_choice_is_required')
        # `completion` applies only the creates the fresh plan still shows (patch C's gates) and refuses a plan with nothing to create.
        return {'class': 'touched', 'review_flag': 'platform_completion_recovery', 'apply_action': 'recover'}
    if kind == 'complete':
        raise DevPathError('platform_already_complete')
    raise DevPathError('platform_state_unknown_teardown_only')


MOSIP_RECOVERIES = ('none', 'completion')


def mosip_mode(*, managed, recovery, start_at):
    """Which MOSIP path a continuation takes, decided from the MOSIP layer's actual Terraform state BEFORE the review (the review carries the recovery flag).

    A MOSIP start on a layer with no managed resources is fresh and takes no recovery choice. A layer that holds resources (an apply that was interrupted: a time budget, a
    lost run) is never assumed clean: it takes exactly the `completion` choice, which the review and plan then prove against the initialization record and the live state
    (the review refuses when that record cannot be read). A platform start never touches MOSIP here and takes no choice."""
    if recovery not in MOSIP_RECOVERIES:
        raise DevPathError('bad_mosip_recovery_choice')
    if start_at != 'mosip':
        if recovery != 'none':
            raise DevPathError('mosip_recovery_needs_a_mosip_start')
        return {'class': 'not_started_here', 'review_flag': None}
    if not isinstance(managed, int) or isinstance(managed, bool) or managed < 0:
        raise DevPathError('mosip_state_unreadable')
    if managed == 0:
        if recovery != 'none':
            raise DevPathError('recovery_not_applicable_to_a_fresh_mosip')
        return {'class': 'fresh', 'review_flag': None}
    if recovery == 'none':
        raise DevPathError('mosip_touched_a_recovery_choice_is_required')
    return {'class': 'touched', 'review_flag': 'mosip_completion_recovery'}


def bind_operation(dev, chain, ownership_store, authorization, *, chain_id, now, actions, run_id, read_json, inputs_now, liveness, init_status, tfstate_managed,
                   recovery, start_at='platform', mosip_managed=None, mosip_recovery='none', review_retained=None):
    """Judge, write the one write-once binding, settle orphaned attempts, and say what the continuation runs. Every refusal happens before the first write
    except a platform decision that needs no write; the binding is the only durable change, then each orphan is ended with one conditional write."""
    held = dev.read_hold(chain_id)
    state, _, _ = chain.read()
    ownership = ownership_store.read()[0]
    binding = dc.bind(held, now=now, authorization=authorization, run_id=run_id, actions=actions, state=state, ownership=ownership,
                      outputs_now=retained_outputs(read_json, state), preserved_inputs_now=inputs_now, liveness=liveness)
    mode = platform_mode(state, init_status=init_status, tfstate_managed=tfstate_managed, recovery=recovery, start_at=start_at)
    mosip = mosip_mode(managed=mosip_managed, recovery=mosip_recovery, start_at=start_at)      # every refusal above and here comes before the one write
    digest = dev.write_binding(binding)
    settled = dc.settle_orphans(state, liveness_ok=True, read_state=lambda: chain.read()[:2], transition=chain.transition, binding=binding)
    reviews = dc.settle_unplanned_reviews(chain.read()[0], liveness_ok=True, read_state=lambda: chain.read()[:2], transition=chain.transition, binding=binding,
                                          review_exists=lambda stage, number: read_json(stage, 'plan', number) is not None)
    after = chain.read()[0]
    found = resolve(after, read_json, review_retained)
    platform_attempt = platform_bundle = ''
    if start_at == 'mosip':
        platform_attempt = len(after['stages']['platform'])
        manifest = read_json('platform', 'plan', platform_attempt)
        entry = (manifest or {}).get('files', {}).get('bundle.tar')
        if not entry:
            raise DevPathError('no_platform_bundle')
        platform_bundle = entry['sha256']
    return {'binding_sha256': digest, 'authorization_id': binding['authorization_id'], 'session_expires_at': binding['session_expires_at'],
            'settled': settled, 'settled_reviews': reviews, 'mode': mode, 'mosip_mode': mosip, 'platform_attempt': platform_attempt, 'platform_bundle_sha256': platform_bundle,
            # The journey records one fixed attempt (`vpn-journey` attempt 1, evidence written once): a continuation can run it only if none was recorded.
            'journey_available': 'false' if 'vpn-journey' in after['stages'] else 'true', **found}


def bind_inspect_operation(dev, chain, ownership_store, authorization, *, chain_id, now, actions, run_id, liveness, read_json, review_retained=None):
    """Judge and write the one write-once inspect binding, and say which retained attempts the read-only diagnostic should read. Nothing else is written."""
    held = dev.read_hold(chain_id)
    state, _, _ = chain.read()
    binding = dc.bind_inspect(held, now=now, authorization=authorization, run_id=run_id, actions=actions, state=state,
                              ownership=ownership_store.read()[0], liveness=liveness)
    found = resolve(state, read_json, review_retained)
    digest = dev.write_binding(binding)
    return {'binding_sha256': digest, 'authorization_id': binding['authorization_id'], 'expires_at': binding['session_expires_at'], 'mode': 'inspect',
            'mosip_attempt': max(len(state['stages'].get('mosip', [])), 1), 'platform_attempt': max(len(state['stages'].get('platform', [])), 1), **found}


def bind_repair_operation(dev, chain, ownership_store, authorization, *, chain_id, now, actions, run_id, liveness, read_json, review_retained=None):
    """Judge and write the one write-once repair binding, and say which retained attempts the repair reads. Nothing else is written."""
    held = dev.read_hold(chain_id)
    state, _, _ = chain.read()
    binding = dc.bind_repair(held, now=now, authorization=authorization, run_id=run_id, actions=actions, state=state,
                             ownership=ownership_store.read()[0], liveness=liveness)
    found = resolve(state, read_json, review_retained)
    digest = dev.write_binding(binding)
    return {'binding_sha256': digest, 'authorization_id': binding['authorization_id'], 'expires_at': binding['session_expires_at'], 'mode': 'repair',
            'mosip_attempt': max(len(state['stages'].get('mosip', [])), 1), **found}


def bind_cleanup_operation(dev, chain, ownership_store, authorization, *, chain_id, now, actions, run_id, liveness):
    """Judge and write the one write-once cleanup binding (teardown only, no session or setup-authorization expiry). Nothing else changes."""
    held = dev.read_hold(chain_id)
    state, _, _ = chain.read()
    binding = dc.bind_cleanup(held, now=now, authorization=authorization, run_id=run_id, actions=actions, state=state,
                              ownership=ownership_store.read()[0], liveness=liveness)
    digest = dev.write_binding(binding)
    return {'binding_sha256': digest, 'authorization_id': binding['authorization_id'], 'expires_at': binding['session_expires_at'], 'mode': 'cleanup'}


FINISH_WORKFLOW = 'Sandbox Kit orchestrator DEV finish (teardown, inventory, release)'
CONTINUE_WORKFLOW = 'Sandbox Kit orchestrator DEV N+1 to end (continue)'
CLEANUP_WORKFLOW = 'Sandbox Kit orchestrator DEV cleanup (teardown after the setup authorization expired)'
SETTLE_WORKFLOW = 'Sandbox Kit orchestrator DEV settle (record an interrupted teardown attempt as failed)'


def hold_summary(held, state, size):
    """The run summary of the setup: exactly what succeeded and is retained, that it is still running, the deadline that nothing enforces, and how to finish."""
    done = ', '.join('%s (attempt %d, %s)' % (stage, len(state['stages'][stage]), state['stages'][stage][-1][-1]) for stage in dc.PRESERVED)
    return '\n'.join([
        '### Development hold: %s' % held['chain_id'],
        '- Checkpoint (fixed): after the Rancher apply, before any platform review. Retained and applied: %s.' % done,
        '- Generation `%s`, setup commit `%s`, size `%s`. Ownership is held by this chain.' % (held['deployment_generation'], held['setup_revision'], size),
        '- **Everything is still RUNNING and costing money** (about 82 vCPUs for the full RDI size) until it is finished.',
        '- Continue with **%s**, chain `%s`, at a new commit if you like.' % (CONTINUE_WORKFLOW, held['chain_id']),
        '- Hold: %d day(s) from the hold. Continuations are refused after `%s`. That is a MANUAL deadline: nothing stops the environment or its cost when it passes, and nothing tears it down.' % (held.get('hold_days', 2), held['session_expires_at']),
        '- Finish with **%s**, chain `%s`: a person must dispatch it. It works after any failed continuation, until the setup authorization expires at `%s`.' % (FINISH_WORKFLOW, held['chain_id'], held['authorization_expires_at']),
        '- **Finish no later than `%s`** (the supervised deadline).' % held['session_expires_at'],
        '- If a finish run is cancelled or lost during the teardown apply, the attempt stays `applying` and a second finish is refused: dispatch **%s** (same chain, the attempt number), then finish again.' % SETTLE_WORKFLOW,
        '- AFTER the setup authorization expires (`%s`) the finish workflow is refused. Dispatch **%s** instead, same chain: it makes its own fresh authorization, binds it to this held chain (the hold, the owner, the generation and nothing live are re-checked) and runs only the reviewed teardown, inventory and release. It needs the same actor and the current head of the registered branch.' % (held['authorization_expires_at'], CLEANUP_WORKFLOW),
        '- `runtime_accepted` is false. This development path never replaces the final uninterrupted acceptance run.', ''])


def hold_summary_complete(held, state, size):
    """The run summary of a COMPLETE hold (selection profile): what applied, that it is still RUNNING, and how to finish. Nothing can be continued."""
    done = ', '.join('%s (attempt %d, %s)' % (stage, len(state['stages'][stage]), state['stages'][stage][-1][-1]) for stage in dc.COMPLETE_STAGES)
    journey = state['stages'].get('vpn-journey')
    return '\n'.join([
        '### Selection-profile hold: %s' % held['chain_id'],
        '- Applied and retained: %s. Browser journey: %s.' % (done, ('attempt %d, %s' % (len(journey), journey[-1][-1])) if journey else 'not run'),
        '- Generation `%s`, setup commit `%s`, size `%s`. Ownership is held by this chain.' % (held['deployment_generation'], held['setup_revision'], size),
        '- **Everything is still RUNNING and costing money** until it is finished. There is nothing to continue: this hold is final.',
        '- Hold: %d day(s). Finish no later than `%s`. That is a MANUAL deadline: nothing stops the environment or its cost when it passes.' % (held.get('hold_days', 2), held['session_expires_at']),
        '- Finish with **%s**, chain `%s`: a person must dispatch it, until the setup authorization expires at `%s`.' % (FINISH_WORKFLOW, held['chain_id'], held['authorization_expires_at']),
        '- AFTER that expiry dispatch **%s** instead, same chain: it makes its own authorization, binds it to this held chain and runs only the reviewed teardown, inventory and release.' % CLEANUP_WORKFLOW,
        '- `runtime_accepted` is false.', ''])


def hold_record(state, authorization, outputs, inputs_sha256, now, hold_days=dc.DEFAULT_HOLD_DAYS):
    return dc.hold(state, authorization, outputs, inputs_sha256, now, hold_days)


def finish_check(held, *, now, ownership, state):
    return dc.finish(held, now=now, ownership=ownership, state=state)


def _context(environment):
    import chain_authorization_dispatch as dispatch
    import chain_stage_interface
    import kit_environments as ke
    config = ke.load()
    store = dispatch.authorization_store(environment, config)
    dev = DevStore(store.client, store.bucket, store.account_id, store.kms_key_arn, environment, store.storage_protection_verifier)

    def read_json(*args, **kwargs):
        return evidence_reader(store, environment, chain_id_holder[0])(*args, **kwargs)
    chain_id_holder = ['']
    return config, store, dev, read_json, chain_id_holder


def _write_outputs(**values):
    path = os.environ.get('GITHUB_OUTPUT')
    if path:
        with open(path, 'a', encoding='utf-8') as stream:
            for name, value in values.items():
                stream.write('%s=%s\n' % (name, value))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('hold', 'hold-complete', 'resolve', 'bind', 'bind-inspect', 'bind-repair', 'bind-cleanup', 'finish-check', 'hold-summary', 'settle'))
    parser.add_argument('--start-at', default='platform', choices=('platform', 'mosip'))
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--platform-recovery', default='none', choices=PLATFORM_RECOVERIES)
    parser.add_argument('--mosip-recovery', default='none', choices=MOSIP_RECOVERIES)
    parser.add_argument('--stage', default='teardown', choices=sorted(dc.SETTLEABLE))
    parser.add_argument('--attempt', type=int)
    parser.add_argument('--expect-path', choices=('reviewed_teardown', 'fresh_cleanup_authorization'), help='finish-check: refuse unless this is the available teardown path')
    args = parser.parse_args(argv)
    os.umask(0o077)
    import chain_ownership
    import chain_state_store
    import kit_environments as ke
    if not CHAIN.fullmatch(args.chain_id):
        parser.error('bad chain id')
    config, store, dev, read_json, holder = _context(args.environment)
    holder[0] = args.chain_id
    now = dt.datetime.now(dt.timezone.utc)
    common = (store.client, store.bucket, store.account_id, store.kms_key_arn, args.environment)
    verifier = {'storage_protection_verifier': store.storage_protection_verifier}
    chain = chain_state_store.ChainStateStore(*common, args.chain_id, **verifier)
    state, etag, _ = chain.read()
    ownership = chain_ownership.ChainOwnership(*common, **verifier).read()[0]
    try:
        if args.command == 'hold':
            record, _, _ = store.read(args.chain_id)
            outputs = retained_outputs(read_json, state)
            import chain_authorization_dispatch as dispatch
            held = hold_record(state, record, outputs, preserved_inputs_digest(KIT, ke.environment(args.environment, config)), now, dispatch.hold_days() or dc.DEFAULT_HOLD_DAYS)
            digest = dev.write_hold(held)
            _write_outputs(hold_sha256=digest, session_expires_at=held['session_expires_at'])
            print(json.dumps({'held': True, 'chain_id': args.chain_id, 'hold_days': held['hold_days'], 'session_expires_at': held['session_expires_at'], 'deadline': held['deadline'],
                              'authorization_expires_at': held['authorization_expires_at'], 'hold_sha256': digest}, sort_keys=True))
        elif args.command == 'hold-complete':
            record, _, _ = store.read(args.chain_id)
            import chain_authorization_dispatch as dispatch
            held = dc.hold_complete(state, record, preserved_inputs_digest(KIT, ke.environment(args.environment, config)), now, dispatch.hold_days() or dc.DEFAULT_HOLD_DAYS)
            digest = dev.write_hold(held)
            _write_outputs(hold_sha256=digest, session_expires_at=held['session_expires_at'])
            print(json.dumps({'held': True, 'kind': 'complete', 'chain_id': args.chain_id, 'hold_days': held['hold_days'], 'session_expires_at': held['session_expires_at'],
                              'authorization_expires_at': held['authorization_expires_at'], 'hold_sha256': digest}, sort_keys=True))
        elif args.command == 'resolve':
            held = dev.read_hold(args.chain_id)
            found = resolve(state, read_json, _Collectors(store, args.environment, config).capacity_review_retained, resolve_stages(held))
            _write_outputs(hosts_attempt=found['attempts']['hosts'], capacity_attempt=found['attempts']['capacity'], rancher_attempt=found['attempts'].get('rancher', ''),
                           bundle_sha256=found['bundle_sha256'])
            print(json.dumps(found, sort_keys=True))
        elif args.command == 'hold-summary':
            held = dev.read_hold(args.chain_id)
            print((hold_summary_complete if held.get('kind') == 'complete' else hold_summary)(held, state, ke.environment(args.environment, config)['size']))
        elif args.command == 'bind-repair':
            run_id = os.environ['GITHUB_RUN_ID']
            actions = {'repository': os.environ.get('GITHUB_REPOSITORY'), 'ref': os.environ.get('GITHUB_REF'), 'sha': os.environ.get('GITHUB_SHA'),
                       'actor': os.environ.get('GITHUB_ACTOR'), 'triggering_actor': os.environ.get('GITHUB_TRIGGERING_ACTOR')}
            collect = _Collectors(store, args.environment, config)
            record, _, _ = store.read('chain-' + run_id)
            liveness = liveness_snapshot(run_id, args.chain_id.removeprefix('chain-'), collect.list_runs, collect.get_run, collect.guard_present, now)
            result = bind_repair_operation(dev, chain, chain_ownership.ChainOwnership(*common, **verifier), record, chain_id=args.chain_id, now=now, actions=actions,
                                           run_id=run_id, liveness=liveness, read_json=read_json, review_retained=collect.capacity_review_retained)
            _write_outputs(authorization_id=result['authorization_id'], hosts_attempt=result['attempts']['hosts'], capacity_attempt=result['attempts']['capacity'],
                           mosip_attempt=result['mosip_attempt'])
            print(json.dumps(result, sort_keys=True))
        elif args.command == 'bind-inspect':
            run_id = os.environ['GITHUB_RUN_ID']
            actions = {'repository': os.environ.get('GITHUB_REPOSITORY'), 'ref': os.environ.get('GITHUB_REF'), 'sha': os.environ.get('GITHUB_SHA'),
                       'actor': os.environ.get('GITHUB_ACTOR'), 'triggering_actor': os.environ.get('GITHUB_TRIGGERING_ACTOR')}
            collect = _Collectors(store, args.environment, config)
            record, _, _ = store.read('chain-' + run_id)
            liveness = liveness_snapshot(run_id, args.chain_id.removeprefix('chain-'), collect.list_runs, collect.get_run, collect.guard_present, now)
            result = bind_inspect_operation(dev, chain, chain_ownership.ChainOwnership(*common, **verifier), record, chain_id=args.chain_id, now=now, actions=actions,
                                            run_id=run_id, liveness=liveness, read_json=read_json, review_retained=collect.capacity_review_retained)
            _write_outputs(authorization_id=result['authorization_id'], hosts_attempt=result['attempts']['hosts'], capacity_attempt=result['attempts']['capacity'],
                           mosip_attempt=result['mosip_attempt'], platform_attempt=result['platform_attempt'])
            print(json.dumps(result, sort_keys=True))
        elif args.command == 'finish-check':
            verdict = finish_check(dev.read_hold(args.chain_id), now=now, ownership=ownership, state=state)
            _write_outputs(available=str(verdict['available']).lower(), path=verdict['path'])
            print(json.dumps(verdict, sort_keys=True))
            if not verdict['available']:
                parser.error('Teardown is not available for this chain')
            if args.expect_path and verdict['path'] != args.expect_path:
                parser.error('Wrong workflow for this chain: the setup authorization has expired, so dispatch the DEV cleanup workflow instead of the finish'
                             if verdict['path'] == 'fresh_cleanup_authorization' else
                             'Wrong workflow for this chain: the setup authorization is still valid, so use the DEV finish workflow')
        elif args.command == 'bind-cleanup':
            run_id = os.environ['GITHUB_RUN_ID']
            actions = {'repository': os.environ.get('GITHUB_REPOSITORY'), 'ref': os.environ.get('GITHUB_REF'), 'sha': os.environ.get('GITHUB_SHA'),
                       'actor': os.environ.get('GITHUB_ACTOR'), 'triggering_actor': os.environ.get('GITHUB_TRIGGERING_ACTOR')}
            collect = _Collectors(store, args.environment, config)
            record, _, _ = store.read('chain-' + run_id)
            liveness = liveness_snapshot(run_id, args.chain_id.removeprefix('chain-'), collect.list_runs, collect.get_run, collect.guard_present, now)
            result = bind_cleanup_operation(dev, chain, chain_ownership.ChainOwnership(*common, **verifier), record, chain_id=args.chain_id, now=now,
                                            actions=actions, run_id=run_id, liveness=liveness)
            _write_outputs(authorization_id=result['authorization_id'], cleanup_expires_at=result['expires_at'])
            print(json.dumps(result, sort_keys=True))
        elif args.command == 'settle':
            run_id = os.environ['GITHUB_RUN_ID']
            if args.attempt is None:
                parser.error('--attempt is required')
            actors = {os.environ.get('GITHUB_ACTOR'), os.environ.get('GITHUB_TRIGGERING_ACTOR')}
            if len(actors) != 1:
                raise dc.ContinuationRefused('not_the_authorizing_actor')
            collect = _Collectors(store, args.environment, config)
            record, _, _ = store.read(args.chain_id)
            liveness = liveness_snapshot(run_id, args.chain_id.removeprefix('chain-'), collect.list_runs, collect.get_run, collect.guard_present, now)
            result = dc.settle(dev.read_hold(args.chain_id), now=now, run_id=run_id, actor=actors.pop(), authorization=record, state=state, ownership=ownership,
                               liveness=liveness, stage=args.stage, attempt=args.attempt, read_state=lambda: chain.read()[:2], transition=chain.transition)
            print(json.dumps(result, sort_keys=True))
        else:
            run_id = os.environ['GITHUB_RUN_ID']
            actions = {'repository': os.environ.get('GITHUB_REPOSITORY'), 'ref': os.environ.get('GITHUB_REF'), 'sha': os.environ.get('GITHUB_SHA'),
                       'actor': os.environ.get('GITHUB_ACTOR'), 'triggering_actor': os.environ.get('GITHUB_TRIGGERING_ACTOR')}
            collect = _Collectors(store, args.environment, config)
            held = dev.read_hold(args.chain_id)
            record, _, _ = store.read('chain-' + run_id)
            liveness = liveness_snapshot(run_id, args.chain_id.removeprefix('chain-'), collect.list_runs, collect.get_run, collect.guard_present, now)
            result = bind_operation(dev, chain, chain_ownership.ChainOwnership(*common, **verifier), record, chain_id=args.chain_id, now=now, actions=actions,
                                    run_id=run_id, read_json=read_json, inputs_now=preserved_inputs_digest(KIT, ke.environment(args.environment, config)),
                                    liveness=liveness, **dict(zip(('init_status', 'tfstate_managed'), platform_facts(state))),
                                    recovery=args.platform_recovery, start_at=args.start_at, mosip_recovery=args.mosip_recovery,
                                    mosip_managed=collect.mosip_managed() if args.start_at == 'mosip' else None, review_retained=collect.capacity_review_retained)
            _write_outputs(authorization_id=result['authorization_id'], hosts_attempt=result['attempts']['hosts'], capacity_attempt=result['attempts']['capacity'],
                           rancher_attempt=result['attempts']['rancher'], bundle_sha256=result['bundle_sha256'], platform_class=result['mode']['class'],
                           review_flag=result['mode']['review_flag'] or '', mosip_review_flag=result['mosip_mode']['review_flag'] or '', apply_action=result['mode']['apply_action'] or '',
                           session_expires_at=result['session_expires_at'], platform_attempt=result['platform_attempt'],
                           platform_bundle_sha256=result['platform_bundle_sha256'], journey_available=result['journey_available'])
            print(json.dumps(result, sort_keys=True))
    except (DevPathError, dc.ContinuationRefused) as refusal:
        parser.error('Development path refused: ' + refusal.code)
    except Exception as failure:
        code = getattr(failure, 'code', None)
        parser.error('Development path failed: %s%s' % (type(failure).__name__, ' ' + code if isinstance(code, str) and code.isalnum() else ''))


if __name__ == '__main__':
    main()

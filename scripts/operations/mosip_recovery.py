#!/usr/bin/env python3
"""Bounded MOSIP recovery rules for the browser orchestrator.

A recovery pass is a fresh review, a fresh plan and a fresh single-use execution claim on the next attempt of the
same chain; the chain gate already refuses a pass unless the previous attempt ended `failed` or `expired`, and the
authorization bounds the pass count. This module adds the two rules the gate cannot know:

* a recovery plan may only create or leave unchanged: any update, replace or delete, or any AWS resource, refuses it;
* a pass is not started when the same failure signature has just repeated.

The failure signature is derived from retained diagnostics, never from a guess: normalized error lines with numbers,
addresses and generated name suffixes removed, so the same fault hashes the same across attempts.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

MAX_RECOVERY_PASSES = 4          # a hard limit, not a target
DEV_RECOVERY_PASSES = 15         # the diagnostic (development) path only: the continuation workflows carry KIT_CONTINUATION_AUTHORIZATION_ID
SIGNATURE_FILE = 'failure-signature.json'
_INTERESTING = re.compile(r'error|failed|refused|unreachable|no route|timed? ?out|deadline|denied|not found|backoff', re.I)
_ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
_SOURCES = ('stage.log', 'phase.stderr', 'preflight.log')
# Informational lines the PostgreSQL readiness probe prints even when it passes (`net_route=sh: 21: ip: not found` on a runner without iproute2). They are not failure
# evidence, and they were in every retained signature of this chain.
_INFORMATIONAL = re.compile(r'^(?:net_route|net_arp|tools|probe_[a-z]+|tmp_writable|dns_tool|tcp_tool|dns|addr)=')


class RecoveryRefused(Exception):
    """Carries a fixed reason label only."""


def _normalize(line):
    line = _ANSI.sub('', line).strip()
    line = re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', '<ip>', line)
    line = re.sub(r'\b[0-9a-f]{8}-[0-9a-f-]{27}\b', '<uuid>', line)
    line = re.sub(r'\b[0-9a-f]{8,}\b', '<hex>', line)
    line = re.sub(r'-[a-z0-9]{5}\b(?=\W|$)', '-<id>', line)
    line = re.sub(r'\d+', '#', line)
    return re.sub(r'\s+', ' ', line)[:240]


def failure_signature(files):
    """Return {'signature': sha256, 'lines': [...]} from retained diagnostic files (name -> bytes).

    Only the stage and phase logs and the log of every incomplete workload count; unrelated noise cannot change it."""
    lines = set()
    for name, raw in files.items():
        if name in _SOURCES or (name.startswith('workloads/') and name.endswith('-log.txt')):
            for line in raw.decode('utf-8', 'replace').splitlines():
                if _INTERESTING.search(line) and not line.lstrip().startswith(('File "', 'Traceback')) and not _INFORMATIONAL.match(line.strip()):
                    lines.add(_normalize(line))
    ordered = sorted(line for line in lines if line)
    return {'signature': hashlib.sha256('\n'.join(ordered).encode()).hexdigest(), 'lines': ordered[:40]}


def assert_recovery_counts(plan):
    """Refuse a recovery plan that updates, replaces or deletes anything, or touches AWS resources."""
    changes = plan.get('resource_changes') if isinstance(plan, dict) else None
    if not isinstance(changes, list):
        raise RecoveryRefused('plan_unreadable')
    for row in changes:
        if row.get('mode') != 'managed':
            continue
        actions = row.get('change', {}).get('actions')
        if not isinstance(actions, list) or any(a not in ('create', 'no-op') for a in actions) or 'delete' in actions:
            raise RecoveryRefused('plan_changes_existing')
        if str(row.get('type', '')).startswith('aws_') and actions != ['no-op']:
            raise RecoveryRefused('plan_names_aws_resource')
    return True


def stop_decision(attempt, signatures, unrecorded=frozenset(), not_applied=frozenset(), limit=MAX_RECOVERY_PASSES, unchanged=frozenset()):
    """Decide whether planning `attempt` (>= 2, so recovery pass attempt-1) may start.

    `signatures` maps an earlier attempt number to its failure signature. Attempt 1 is the initial apply.
    `not_applied` names the earlier attempts that never reached the apply (a review that was never planned, a plan that failed): they are not apply failures, so the
    comparison looks past them to the nearest attempt that was.
    `unchanged` names the earlier attempts whose retained plan shows they changed NOTHING (every managed resource a no-op: a pass that only re-verified). Such an attempt is not a
    retry that could have fixed or repeated anything, so the repeated-signature check looks past it; it still counts toward `limit`. It is never an excuse for a changed pass:
    only an attempt proved unchanged is named.
    `unrecorded` names the earlier attempts that ended with NO retained diagnostics at all (a cancelled or timed-out job never ran its diagnostics step). Such an attempt has
    no signature to compare, so the repeat check cannot judge it; exactly ONE pass is allowed after it, and only when no earlier attempt is unrecorded either. That pass
    retains its own diagnostics if it fails, so every later pass is judged by the ordinary rule. An attempt whose diagnostics exist but carry no signature is still refused."""
    if type(attempt) is not int or attempt < 2:
        raise RecoveryRefused('not_a_recovery_attempt')
    earlier = [number for number in range(1, attempt) if number not in not_applied]
    if len(earlier) > limit:                                   # only attempts that reached the apply are passes
        return {'allowed': False, 'reason': 'recovery_limit'}
    if not earlier:
        return {'allowed': False, 'reason': 'previous_failure_not_recorded'}
    if len([number for number in earlier if number in unchanged]) > 1:   # one re-verification pass is allowed after a failure, never a chain of them
        return {'allowed': False, 'reason': 'repeated_unchanged_attempts'}
    compared = [number for number in earlier if number not in unchanged]
    if not compared:
        return {'allowed': False, 'reason': 'previous_failure_not_recorded'}
    last = compared[-1]
    previous = signatures.get(last)
    if not previous:
        if last in unrecorded and not any(number in unrecorded for number in compared[:-1]):
            return {'allowed': True, 'reason': 'previous_attempt_left_no_diagnostics_one_pass_allowed'}
        if last in unrecorded:
            return {'allowed': False, 'reason': 'repeated_attempts_left_no_diagnostics'}
        return {'allowed': False, 'reason': 'previous_failure_not_recorded'}
    if len(compared) >= 2 and signatures.get(compared[-2]) == previous:
        return {'allowed': False, 'reason': 'repeated_failure_signature'}
    return {'allowed': True, 'reason': 'within_limit'}


def read_signatures(environment, chain_id, attempt, *, store):
    import chain_stage_output
    found = {}
    for number in range(1, attempt):
        try:
            found[number] = json.loads(chain_stage_output.read(
                environment, chain_id, 'mosip', 'diagnostics', number, SIGNATURE_FILE, store=store))['signature']
        except Exception:
            continue
    return found


def read_plan_file(environment, chain_id, attempt, name, *, store):
    """One file of a MOSIP attempt's retained PLAN evidence (`chain_plan_evidence`: files beside their own `plan-evidence.json` manifest, NOT the `output-evidence.json` of
    `chain_stage_output`), checked against the manifest's digest and size before it is returned."""
    import chain_stage_interface
    prefix = chain_stage_interface.evidence_prefix(environment, chain_id, 'mosip', 'plan', attempt)
    args = {'Bucket': store.bucket, 'ExpectedBucketOwner': store.account_id}

    def get(key):
        stream = store.client.get_object(**args, Key=key)['Body']
        try:
            return stream.read(1024 * 1024 * 1024)
        finally:
            if hasattr(stream, 'close'):
                stream.close()
    manifest = json.loads(get(prefix + 'plan-evidence.json'))
    data = get(prefix + name)
    entry = manifest['files'][name]
    if hashlib.sha256(data).hexdigest() != entry['sha256'] or len(data) != entry['bytes']:
        raise ValueError('The retained plan differs from its recorded digest')
    return data


def unchanged_attempts(environment, chain_id, attempt, *, store, not_applied=frozenset(), why=None):
    """The earlier MOSIP attempts (2 and later; attempt 1 is the initial apply) whose RETAINED plan proves they changed nothing: a readable plan with at least one managed
    resource where every managed resource is a no-op, from a completion-recovery pass. An unreadable, empty or changing plan is NOT unchanged: when in doubt the attempt counts as a
    real retry. `why` (a dict) receives, per attempt, the one reason it was or was not counted (a label only, never content)."""
    found = set()
    reasons = why if why is not None else {}
    for number in range(2, attempt):
        if number in not_applied:
            reasons[number] = 'never_applied'
            continue
        try:
            plan = json.loads(read_plan_file(environment, chain_id, number, 'prepared-plan.json', store=store))
        except Exception as error:
            reasons[number] = 'plan_unreadable:' + type(error).__name__
            continue
        try:
            proposed = json.loads(read_plan_file(environment, chain_id, number, 'proposed-stage.json', store=store))
        except Exception as error:
            reasons[number] = 'proposed_stage_unreadable:' + type(error).__name__
            continue
        if not plan_changes_nothing(plan):
            changes = plan.get('resource_changes') if isinstance(plan, dict) else None
            actions = sorted({'/'.join(row['change'].get('actions') or []) for row in changes if isinstance(row, dict) and row.get('mode') == 'managed' and isinstance(row.get('change'), dict)}) if isinstance(changes, list) else []
            reasons[number] = 'plan_changes_something:' + ','.join(actions)[:80]
        elif not is_completion_recovery(proposed):
            keys = sorted(proposed.get('stages')) if isinstance(proposed, dict) and isinstance(proposed.get('stages'), dict) else sorted(proposed)[:8] if isinstance(proposed, dict) else []
            reasons[number] = 'not_a_completion_recovery_pass:keys=' + ','.join(str(k) for k in keys)[:80]
        else:
            reasons[number] = 'unchanged'
            found.add(number)
    return frozenset(found)


def is_completion_recovery(proposed):
    """True only when the retained proposed stage of the attempt is a MOSIP completion-recovery pass. A no-op Terraform plan is not proof by itself that the attempt changed
    nothing else: only this pass, with no creates in its plan, takes the converged path that applies nothing, deletes nothing and restarts nothing (reference_first_run
    `complete_mosip_after_initializer` returns before any removal, restart or apply). A normal deploy pass can do other things around a no-op plan, so it is never unchanged."""
    stages = proposed.get('stages') if isinstance(proposed, dict) else None
    return isinstance(stages, dict) and any(isinstance(row, dict) and row.get('mosip_completion_recovery') is True for row in stages.values())


def plan_changes_nothing(plan):
    changes = plan.get('resource_changes') if isinstance(plan, dict) else None
    managed = [row for row in changes if isinstance(row, dict) and row.get('mode') == 'managed'] if isinstance(changes, list) else []
    return bool(managed) and all((row.get('change') or {}).get('actions') == ['no-op'] for row in managed)


def never_applied(environment, chain_id, attempt, *, store):
    """The earlier MOSIP attempts, from the chain state, whose history never reached `applying`."""
    import chain_state_store
    state = chain_state_store.ChainStateStore(store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id,
                                              storage_protection_verifier=store.storage_protection_verifier).read()[0]
    history = state['stages'].get('mosip', [])
    return frozenset(number for number in range(1, attempt) if number <= len(history) and 'applying' not in history[number - 1])


_PRELUDE = ('Guard acquired:', 'SENSITIVE DEBUG LOGGING IS ENABLED')
_FRAME = re.compile(r'  File "[^"\n]*/([A-Za-z0-9_]+\.py)", line [0-9]+, in ([^\n]+)')
_ADAPTER_FILES = frozenset({'reference_first_run.py', 'reference_runtime.py'})
_MUTATING = frozenset({'initialize_stage', 'apply', 'invoke', 'run_initialization', 'apply_once'})


def stage_failed_before_apply(log_text):
    """True only when the retained stage log is exactly: the guard line (and the sensitive-logging notice), ONE traceback whose frames are
    `<module>` -> `main` -> `run_stages` at its adapter construction (`adapter = adapter_factory(...)`) -> frames inside the adapter's own constructor, no frame in
    `initialize_stage` or any apply or command invocation, and nothing after the exception line but the guard release.

    Why that proves no apply: `run_stages` builds every plan and adapter in a first loop and initializes or applies only in a second loop, so a failure raised
    from `adapter_factory` happens before the second loop starts. The retained evidence holds no other explicit signal: the chain state marks `applying` when the job starts,
    and the stage log holds no Terraform output. Found live (chain-45256486141, attempts 9 and 10). Any other shape of log, a second traceback, extra output before the
    traceback, or text that merely mentions the function, is NOT classified: an attempt that is not classified counts as an apply that failed."""
    if not isinstance(log_text, str):
        return False
    lines = log_text.splitlines()
    if log_text.count('Traceback (most recent call last):') != 1:
        return False
    start = next((i for i, line in enumerate(lines) if line == 'Traceback (most recent call last):'), None)
    if start is None or not lines or not lines[0].startswith('Guard acquired:') or any(not l.startswith(_PRELUDE) for l in lines[:start]):
        return False
    frames, i = [], start + 1
    while i < len(lines) and lines[i].startswith('  File '):
        match = _FRAME.fullmatch(lines[i])
        if not match:
            return False
        code = []
        i += 1
        while i < len(lines) and lines[i].startswith('    '):
            code.append(lines[i].strip())
            i += 1
        frames.append((match.group(1), match.group(2), code))
    if len(frames) < 4 or [f[:2] for f in frames[:3]] != [('reference_stages.py', '<module>'), ('reference_stages.py', 'main'), ('reference_stages.py', 'run_stages')]:
        return False
    if not any(l.startswith('adapter = adapter_factory(') for l in frames[2][2]):
        return False
    if any(f[0] not in _ADAPTER_FILES or f[1] in _MUTATING or f[1].startswith('<lambda') for f in frames[3:]):
        return False
    rest = lines[i:]                                           # the exception line, then only the guard release
    return bool(rest) and bool(rest[0]) and not rest[0].startswith((' ', 'Traceback')) and all(l.startswith('Guard released:') for l in rest[1:])


def failed_before_apply(environment, chain_id, numbers, *, store):
    """The MOSIP attempts among `numbers` whose retained stage log shows a failure before the apply began. Anything unreadable is NOT in the set (fail closed)."""
    import chain_stage_output
    found = set()
    for number in numbers:
        try:
            raw = chain_stage_output.read(environment, chain_id, 'mosip', 'diagnostics', number, 'stage.log', store=store)
        except Exception:
            continue
        if stage_failed_before_apply(raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw):
            found.add(number)
    return frozenset(found)


def diagnostics_retained(environment, chain_id, attempt, *, store):
    """Whether ANY diagnostics object of the MOSIP attempt is retained, from the version listing (the chain-store role cannot list objects, and a missing key answers 403)."""
    import chain_stage_interface
    prefix = chain_stage_interface.evidence_prefix(environment, chain_id, 'mosip', 'diagnostics', attempt)
    marker = {}
    for _ in range(5):
        page = store.client.list_object_versions(Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Prefix=prefix, **marker) or {}
        if any(str(row.get('Key', '')).startswith(prefix) for row in page.get('Versions', [])):
            return True
        if page.get('IsTruncated') is False:
            return False
        if not page.get('NextKeyMarker') and not page.get('NextVersionIdMarker'):
            return False
        marker = {'KeyMarker': page.get('NextKeyMarker'), 'VersionIdMarker': page.get('NextVersionIdMarker')}
    raise RecoveryRefused('diagnostics_listing_incomplete')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--attempt', type=int, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    import chain_authorization_dispatch as dispatch
    import kit_environments as ke
    store = dispatch.authorization_store(args.environment, ke.load())
    signatures = read_signatures(args.environment, args.chain_id, args.attempt, store=store)
    not_applied = never_applied(args.environment, args.chain_id, args.attempt, store=store)
    not_applied |= failed_before_apply(args.environment, args.chain_id, [n for n in range(1, args.attempt) if n not in not_applied], store=store)
    unrecorded = frozenset(number for number in range(1, args.attempt) if number not in signatures and number not in not_applied
                           and not diagnostics_retained(args.environment, args.chain_id, number, store=store))
    limit = DEV_RECOVERY_PASSES if os.environ.get('KIT_CONTINUATION_AUTHORIZATION_ID') else MAX_RECOVERY_PASSES
    why = {}
    unchanged = unchanged_attempts(args.environment, args.chain_id, args.attempt, store=store, not_applied=not_applied, why=why)
    decision = stop_decision(args.attempt, signatures, unrecorded, not_applied, limit, unchanged)
    print(json.dumps(dict(decision, unchanged_check={str(k): v for k, v in sorted(why.items())}), sort_keys=True))
    if not decision['allowed']:
        parser.error('MOSIP recovery stopped: ' + decision['reason'])


if __name__ == '__main__':
    main()

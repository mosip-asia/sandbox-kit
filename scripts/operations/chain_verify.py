#!/usr/bin/env python3
"""Run a chain-bound no-change Terraform plan and MOSIP workload verification."""
import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_stage_output
import chain_state_store
import chain_ownership
import kit_environments as ke
import reference_runtime
import reference_stages
import review_without_recovery


def assert_no_changes(document):
    changes = [row for row in document.get('resource_changes', []) or []
               if row.get('mode') == 'managed' and row.get('change', {}).get('actions') != ['no-op']]
    if changes:
        raise ValueError('Post-apply plan contains managed changes')
    return len([row for row in document.get('resource_changes', []) or [] if row.get('mode') == 'managed'])


def bundle_root_for_work(work):
    """Return the canonical RUNNER_TEMP/reference directory for reference-logs/commands work."""
    work = Path(work).absolute()
    return work.parent.parent / 'reference'


def planned_stage(result, name):
    """Select the single-stage review returned by reference_stages.plan_stage."""
    if not isinstance(result, dict) or set(result) != {name} or not isinstance(result[name], dict):
        raise ValueError('No-change planner returned an unexpected stage mapping')
    return result[name]


VERIFY_WINDOW = dt.timedelta(hours=6)


def running_commit(state, environment, chain_id, store, now=None):
    """The commit the verification must run at: the chain's own revision, as always; or, only for a development continuation (KIT_CONTINUATION_AUTHORIZATION_ID set),
    the commit of the continuation's bound authorization. Verification is read-only, so nothing is claimed in either case."""
    import chain_gate
    continuation = chain_gate.continuation_from_environment(store, environment)
    if continuation is None:
        return state['revision']
    import dev_continuation
    binding = continuation['binding_store'].read(continuation['authorization_id'])
    if binding.get('environment') != environment or binding.get('authorization_id') != continuation['authorization_id']:
        raise dev_continuation.ContinuationRefused('binding_not_for_this_chain')
    return dev_continuation.read_only_commit(binding, now=now or dt.datetime.now(dt.timezone.utc), chain_id=chain_id, sha=os.environ.get('GITHUB_SHA'))


def rebind_sources(review, running):
    """Bind a retained review's source rows to the running commit, for a repeat verification. A source that still exists is bound at its current bytes; one that was moved
    or removed is dropped, and the current commit's execution sources are added, as a stage rebind does: whatever needs a missing file then refuses by name. Protected
    inputs (the bundle) keep their reviewed digests, nested source records must still resolve, and the no-change plan that follows shows whether the current sources
    still describe the deployed resources."""
    import review_preparation
    current = review_preparation.destroy_sources(KIT, review['environment'])
    for stage in review['stages'].values():
        rows = {}
        for row in stage['bound_files']:
            if row['path'].startswith(review_preparation.SOURCE):
                local = KIT / row['path'][len(review_preparation.SOURCE):]
                if not local.is_file():
                    continue
                row = dict(row, sha256=hashlib.sha256(local.read_bytes()).hexdigest())
            rows[row['path']] = row
        for row in current:
            rows[row['path']] = dict(row)
        stage['bound_files'] = sorted(rows.values(), key=lambda r: r['path'])
        review_preparation.refresh_nested(stage, KIT)
    review['kit_revision'] = running


API_WAIT_SECONDS, API_POLL_SECONDS = 900, 20


def wait_for_api(stage, commands, *, clock=time.monotonic, sleep=time.sleep):
    """Wait, bounded, until every reviewed cluster's Kubernetes API answers ready. Right after a resume the hosts run before the API does, and the no-change plan
    that comes first would fail. Reads only; a stage without a reviewed cluster handoff has nothing to wait for."""
    kube = (stage.get('bootstrap') or {}).get('kubernetes') or {}
    deadline = clock() + API_WAIT_SECONDS
    for cluster, record in sorted((kube.get('kubeconfigs') or {}).items()):
        reference_runtime.read_bound(record['path'], record['sha256'])
        attempt = 0
        while True:
            attempt += 1
            try:
                commands.invoke('api-wait-%s-%d' % (cluster, attempt), [
                    kube['kubectl']['path'], '--kubeconfig=' + record['path'], '--request-timeout=15s', 'get', '--raw', '/readyz'], timeout=30)
                break
            except (RuntimeError, subprocess.TimeoutExpired):
                if clock() >= deadline:
                    raise ValueError('The Kubernetes API of cluster %s did not become ready within %d minutes' % (cluster, API_WAIT_SECONDS // 60)) from None
                sleep(API_POLL_SECONDS)


def verify(environment, chain_id, attempt, review_sha256, bundle_sha256, work, *, store=None):
    config = ke.load()
    store = store or dispatch.authorization_store(environment, config)
    verifier = {'storage_protection_verifier': store.storage_protection_verifier}
    chain = chain_state_store.ChainStateStore(store.client, store.bucket, store.account_id,
        store.kms_key_arn, environment, chain_id, **verifier)
    state, _, _ = chain.read()
    history = state['stages'].get('mosip', [])
    owner = chain_ownership.ChainOwnership(store.client, store.bucket, store.account_id,
        store.kms_key_arn, environment, **verifier)
    owner.require_owner(chain_id=chain_id, deployment_generation=state['deployment_generation'],
                        revision=state['revision'], authorization_id=chain_id)
    running = running_commit(state, environment, chain_id, store)
    # The first verification is part of the deployment and runs at its commit. A repeat of an already verified deployment is read-only and may run at a newer one.
    newer = bool(history and history[-1][-1] == 'verified' and running == state['revision'] and os.environ.get('GITHUB_SHA') != running)
    if newer:
        running = os.environ.get('GITHUB_SHA')
    if (running != os.environ.get('GITHUB_SHA') or not running or not history or attempt != len(history) or
            history[-1][-1] not in ('applied', 'verified')):
        raise ValueError('MOSIP attempt is not the current applied or verified attempt at this commit')
    raw_review = chain_stage_output.read(environment, chain_id, 'mosip', 'plan', attempt, 'stage.json', store=store)
    sealed = chain_stage_output.read(environment, chain_id, 'mosip', 'plan', attempt, 'bundle.tar', store=store)
    if hashlib.sha256(raw_review).hexdigest() != review_sha256 or hashlib.sha256(sealed).hexdigest() != bundle_sha256:
        raise ValueError('Retained MOSIP review or bundle digest differs')
    review = json.loads(raw_review)
    if list(review.get('stages', {})) != ['mosip'] or review.get('kit_revision') != (state['revision'] if newer else running):
        raise ValueError('Retained review is not the current one-stage MOSIP review')
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    bundle_root = bundle_root_for_work(work)
    bundle_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    import hosts_apply
    hosts_apply.extract(sealed, bundle_root)
    if newer:
        rebind_sources(review, running)
    reference_stages.prepare_bundle_tools(review, bundle_root)

    # The retained review's expiry limits applying it. Verification applies nothing, so it runs in its own window, however long ago the deployment was reviewed.
    review['expires_at'] = (dt.datetime.now(dt.timezone.utc) + VERIFY_WINDOW).isoformat()
    commands = reference_runtime.Commands(work, review['expires_at'], environment)
    stage = review['stages']['mosip']
    # A recovered pass was applied with its recovery flag; verification applies nothing, and the stage runner accepts
    # that flag only for `recover`, so it is dropped from this in-memory copy alone.
    for flag in review_without_recovery.FLAGS:
        stage.pop(flag, None)
    if history[-1][-1] == 'verified':
        wait_for_api(stage, commands)
    planned = planned_stage(reference_stages.plan_stage('mosip', stage, commands, 'verify-no-change'), 'mosip')
    plan_doc = json.loads(Path(planned['plan_json_path']).read_bytes())
    count = assert_no_changes(plan_doc)
    review['stages'] = {'mosip': planned}
    # Apply the same reviewed-approval shape without creating a deployment execution claim.
    from chain_apply import approved_review
    approved = approved_review(review, 'mosip', chain_id, running, dt.datetime.now(dt.timezone.utc))
    result = reference_stages.run_stages('verify', approved['stages'], commands)
    summary = {'chain_id': chain_id, 'stage': 'mosip', 'attempt': attempt,
               'no_change_plan': True, 'managed_resources': count, 'first_verification': history[-1][-1] == 'applied',
               'verified_at_commit': running, 'deployed_commit': state['revision'],
               'verification': result.get('workload_verification'), 'runtime_accepted': False}
    output = work / 'verification.json'
    output.write_text(json.dumps(summary, sort_keys=True) + '\n')
    output.chmod(0o600)
    return summary, output


def summary_text(result):
    """The run summary of one verification. Only the profiles verified by profile_verify compare images, so without a comparison the summary says nothing about images."""
    verification = result.get('verification') or {}
    workloads = verification.get('workloads')
    text = 'No-change plan passed for %d managed resources. ' % result['managed_resources']
    text += 'The number of ready workloads was not reported. ' if workloads is None else '%d reviewed workloads are ready. ' % workloads
    images = verification.get('image_comparison')
    if images:
        text += ('%d workload image comparison(s) differed: %s. %d could not be compared. These differences are reported and do not fail readiness verification. ' %
                 (images['different_count'], ', '.join(images['different_workloads']) or 'none', images['unavailable_count']))
    return '## MOSIP post-apply verification\n\n' + text + '`runtime_accepted` remains false.\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--attempt', type=int, required=True)
    parser.add_argument('--review-sha256', required=True)
    parser.add_argument('--bundle-sha256', required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    result, _ = verify(args.environment, args.chain_id, args.attempt, args.review_sha256,
                       args.bundle_sha256, args.work)
    print(json.dumps(result, sort_keys=True))
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as stream:
            stream.write(summary_text(result))


if __name__ == '__main__':
    main()

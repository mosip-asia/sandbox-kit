#!/usr/bin/env python3
"""One sanitized, bounded evidence record for a whole chain run, built after the fact from sources that already exist.

It adds no new way to run or change anything. It reads, read-only: the orchestrator's `needs` context (every job's result and
outputs), the Actions jobs API (job and step ids, times, the failed step), the chain state and ownership record, the execution
claim objects, the stage evidence manifests and failure signatures in the protected store, and a fresh read-only inventory bound
to this chain and run. For each stage and attempt it records the environment, profile, chain and generation, the commit, the run
and job, the stage, action and attempt, start and end, the result, a fixed failure-phase label and the review, bundle, plan and
claim digests. It also says which diagnostic steps were skipped or could not run.

The detailed record goes to the encrypted protected store under the chain (`evidence/<run>/`), once; only a bounded, redacted
summary goes to the public Actions log. It never prints a plan, a kubeconfig, a key, a password, a token or a certificate, and a
failure inside it is recorded and reported, never raised: it runs last and changes nothing, so it cannot affect recovery,
teardown, inventory or release.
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
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]

import diag_safety as ds

SHA = re.compile(r'[0-9a-f]{64}\Z')
# Job name (as in the orchestrator) -> (stage, action). Recovery passes add a `_rN` suffix to the MOSIP jobs.
JOBS = {
    'tls_prepare': ('tls', 'prepare'),
    'public_entry_publish': ('public-entry', 'chain'),
    'public_entry_public_probe': ('public-entry', 'public-probe'),
    'public_entry_private_probe': ('public-entry', 'private-probe'),
    'public_entry_probe_cleanup': ('public-entry', 'cleanup'),
    'artifact_prepare': ('capacity', 'artifact-prepare'), 'capacity_review': ('capacity', 'prepare-review'), 'capacity_plan': ('capacity', 'plan'), 'capacity_apply': ('capacity', 'deploy'),
    'hosts_review': ('hosts', 'prepare-review'), 'hosts_deploy': ('hosts', 'deploy'), 'hosts_inspect': ('hosts', 'inspect'),
    'net_diag_hosts': ('hosts', 'net-diagnostics'),
    'obs_review': ('observation', 'prepare-review'), 'obs_plan': ('observation', 'plan'), 'obs_apply': ('observation', 'deploy'),
    'ranch_review': ('rancher', 'prepare-review'), 'ranch_plan': ('rancher', 'plan'), 'ranch_apply': ('rancher', 'deploy'),
    'platform_review': ('platform', 'prepare-review'), 'platform_plan': ('platform', 'plan'), 'platform_apply': ('platform', 'deploy'),
    'net_diag_platform': ('platform', 'net-diagnostics'),
    'mosip_review': ('mosip', 'prepare-review'), 'mosip_plan': ('mosip', 'plan'), 'mosip_apply': ('mosip', 'deploy'),
    'net_diag_mosip': ('mosip', 'net-diagnostics'), 'mosip_final': ('mosip', 'select-pass'), 'verify': ('mosip', 'verify'),
    'esignet_core': ('esignet-integration', 'chain'), 'esignet_bootstrap': ('esignet-bootstrap', 'chain'),
    'esignet_services': ('esignet-services', 'chain'), 'esignet_final': ('esignet-journey', 'chain'),
    'pause_review': ('pause', 'prepare-review'), 'pause_plan': ('pause', 'plan'), 'pause_apply': ('pause', 'pause'),
    'resume_review': ('resume', 'prepare-review'), 'resume_plan': ('resume', 'plan'), 'resume_apply': ('resume', 'resume'),
    'vpn_journey': ('vpn-journey', 'journey'), 'routing_diag': ('vpn-journey', 'net-diagnostics'),
    'teardown_review': ('teardown', 'prepare-review'), 'teardown_plan': ('teardown', 'plan'), 'teardown_apply': ('teardown', 'teardown'),
    'inventory': ('teardown', 'inventory'), 'abandon': ('teardown', 'abandon'),
}
DIAGNOSTIC_JOBS = frozenset(('net_diag_hosts', 'net_diag_platform', 'net_diag_mosip', 'routing_diag'))
RECOVERY = re.compile(r'^(mosip_(?:review|plan|apply))_r([1-4])$')
# The first matching step name decides the fixed failure-phase label.
PHASES = (('verify the authorized', 'actor_check'), ('locked artifact cache', 'artifact_cache'), ('validate registered scope', 'scope_validation'), ('obtain', 'aws_credentials'),
          ('claim', 'execution_claim'), ('gate', 'chain_gate'), ('restore', 'restore_inputs'), ('fetch the runner', 'vpn_fetch'),
          ('connect', 'network_connect'), ('install', 'install_tools'), ('build the review', 'review_build'),
          ('initialize the backends and run the guarded stage', 'guarded_stage'), ('record the attempt as applied', 'record_applied'),
          ('record the teardown as verified', 'teardown_audit'), ('retain', 'retain_outputs'), ('mark', 'record_state'),
          ('plan', 'plan'), ('apply', 'apply'), ('inspect', 'inspect'), ('diagnos', 'diagnostics'), ('journey', 'journey'),
          ('load the default pages', 'journey_pages'), ('print the bounded', 'log_tail'), ('remove temporary', 'cleanup_temp'))
CLAIM_ACTIONS = ('deploy', 'recover', 'reapply', 'teardown', 'pause', 'resume', 'journey', 'verify', 'inspect')


def parse_job(name):
    """(stage, action, pass number or None) for an orchestrator job name, or None for a job that is not a stage job."""
    match = RECOVERY.match(name)
    if match and (match.group(1) in JOBS):
        stage, action = JOBS[match.group(1)]
        return stage, ('recover' if action == 'deploy' else action), int(match.group(2))
    if name in JOBS:
        stage, action = JOBS[name]
        return stage, action, 0 if name.startswith('mosip_') and name != 'mosip_final' else None
    return None


def group_jobs(api_jobs):
    """Every Actions job, grouped by the orchestrator job that called it. A reusable-workflow job is named `<caller> / <called>`, and a
    nested call adds one more level (`<caller> / <middle> / <inner>`), so several jobs belong to one orchestrator job; none is dropped."""
    groups = {}
    for job in api_jobs or []:
        name = str(job.get('name', ''))
        groups.setdefault(name.split(' / ')[0].strip(), []).append(job)
    return groups


def attribute(jobs, result):
    """One orchestrator job's Actions jobs summarized: all ids, the earliest start and latest end, and every failed job with its failed
    step's fixed label. One distinct failed phase is attributed; several are listed and the attribution is marked ambiguous."""
    failed = []
    for job in jobs:
        conclusion = job.get('conclusion')
        label = failure_phase(job.get('steps'), conclusion if conclusion in ('failure', 'cancelled', 'timed_out') else None)
        if label != 'none' or conclusion in ('failure', 'cancelled', 'timed_out'):
            failed.append({'job_id': job.get('id'), 'name': str(job.get('name', ''))[:80], 'phase': label if label != 'none' else 'unlocated',
                           'conclusion': conclusion})
    starts = sorted(j['started_at'] for j in jobs if j.get('started_at'))
    ends = sorted(j['completed_at'] for j in jobs if j.get('completed_at'))
    phases = sorted({f['phase'] for f in failed})
    if result not in ('failure', 'cancelled'):
        phase, attribution = 'none', 'not_applicable'
    elif not failed:
        phase, attribution = 'unlocated', 'no_failed_job_in_the_api'
    elif len(failed) == 1 or len(phases) == 1:
        phase, attribution = phases[0], 'single' if len(failed) == 1 else 'same_phase_in_several_jobs'
    else:
        phase, attribution = 'ambiguous', 'several_failed_jobs_with_different_phases'
    return {'job_ids': [j.get('id') for j in jobs][:20], 'jobs_in_group': len(jobs), 'started_at': starts[0] if starts else None,
            'ended_at': ends[-1] if ends else None, 'failure_phase': phase, 'attribution': attribution, 'failed_jobs': failed[:10]}


def failure_phase(steps, result=None):
    """A fixed label for the first failed step of a job (from the jobs API); 'none' when nothing failed, and 'unlocated' when the
    job failed or was cancelled but the API names no failed step (cancelled before a step started, or the steps were unavailable)."""
    for step in steps or []:
        if step.get('conclusion') in ('failure', 'timed_out', 'cancelled'):
            lowered = str(step.get('name', '')).lower()
            return next((label for needle, label in PHASES if needle in lowered), 'unclassified')
    return 'unlocated' if result in ('failure', 'cancelled') else 'none'


def _time(value):
    try:
        return dt.datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ')
    except (TypeError, ValueError):
        return None


def digests(outputs):
    """Only values that really are SHA-256 digests, under their output names."""
    return {k: v for k, v in sorted((outputs or {}).items()) if k.endswith('_sha256') and isinstance(v, str) and SHA.match(v)}


def claim_ids(authorization_id, environment, generation, stage, attempt):
    """The claim object id for each candidate action: sha256 of the attempt identity, as chain_execution_record.claim_key."""
    import chain_execution_record as cer
    return {action: cer.claim_key({'authorization_id': authorization_id, 'environment': environment, 'generation': generation,
                                   'stage': stage, 'action': action, 'attempt': attempt}) for action in CLAIM_ACTIONS}


class Sources:
    """Everything the collector reads. Tests replace it; the real one is read-only."""
    def jobs(self):
        raise NotImplementedError

    def state(self):
        raise NotImplementedError

    def ownership(self):
        raise NotImplementedError

    def read_json(self, key):
        raise NotImplementedError

    def list_prefix(self, prefix):
        raise NotImplementedError

    def head(self, key, bucket=None):
        """True when the object exists, False only when it is confirmed not to exist, None when that could not be established
        (access denied, throttling, a network error, anything else)."""
        raise NotImplementedError

    def tls(self):
        raise NotImplementedError

    def inventory(self):
        raise NotImplementedError

    def live_values(self):
        """The generation's live secret values, so anything that echoes one is masked. Never printed or stored."""
        return []


def build(context, needs, src, now=None):
    """The evidence document alone. The live secret values used only for masking never enter it (see build_with_live)."""
    return build_with_live(context, needs, src, now)[0]


def build_with_live(context, needs, src, now=None):
    """The full evidence document. Every source read is isolated: a failure is recorded in `diagnostics`, never raised."""
    now = now or dt.datetime.now(dt.timezone.utc)
    rec = ds.Recorder()
    env, chain = context['environment'], context['chain_id']
    state = rec.run('chain_state', src.state, {}) or {}
    generation = state.get('deployment_generation')
    api_jobs = rec.run('jobs_api', src.jobs, []) or []
    groups = group_jobs(api_jobs)
    # In current runs cache population is nested under start. Attribute only the
    # exact called cache job; keep the historical top-level needs row when present.
    nested_cache = [job for job in api_jobs if job.get('name') == 'start / artifact_prepare / cache']
    if 'start' in needs and 'artifact_prepare' not in needs and nested_cache:
        conclusions = [job.get('conclusion') for job in nested_cache]
        result = ('failure' if any(c in ('failure', 'timed_out', 'action_required') for c in conclusions)
                  else 'cancelled' if 'cancelled' in conclusions
                  else 'success' if all(c == 'success' for c in conclusions)
                  else 'skipped' if all(c == 'skipped' for c in conclusions)
                  else 'unknown')
        needs = dict(needs, artifact_prepare={'result': result, 'outputs': {}})
        groups['artifact_prepare'] = nested_cache
    listing = rec.run('stage_object_listing', lambda: src.list_prefix('environments/%s/chains/%s/' % (env, chain)), []) or []
    objects = {}
    for key in listing:
        match = re.match(r'^environments/[^/]+/chains/[^/]+/([a-z-]+)/([a-z-]+)/([0-9]+)/(.+)$', key)
        if match:
            objects.setdefault((match.group(1), match.group(2), int(match.group(3))), []).append(match.group(4))
    stages = []
    for name in sorted(needs):
        parsed = parse_job(name)
        if parsed is None:
            continue
        stage, action, pass_no = parsed
        node = needs[name] or {}
        outputs = node.get('outputs') or {}
        review_name = re.sub(r'_(plan|apply)', '_review', name)
        attempt = outputs.get('attempt') or ((needs.get(review_name) or {}).get('outputs') or {}).get('attempt')
        attempt = int(attempt) if isinstance(attempt, str) and attempt.isdigit() else (pass_no + 1 if pass_no is not None and name.startswith('mosip_') else None)
        found = attribute(groups.get(name, []), node.get('result'))
        started, ended = _time(found['started_at']), _time(found['ended_at'])
        row = {'job': name, 'stage': stage, 'action': action, 'attempt': attempt, 'result': node.get('result', 'unknown'),
               'job_id': found['job_ids'][0] if found['job_ids'] else None, 'job_ids': found['job_ids'], 'jobs_in_group': found['jobs_in_group'],
               'started_at': found['started_at'], 'ended_at': found['ended_at'],
               'duration_s': int((ended - started).total_seconds()) if started and ended else None,
               'failure_phase': found['failure_phase'], 'attribution': found['attribution'], 'failed_jobs': found['failed_jobs'],
               'digests': digests(outputs) or digests((needs.get(review_name) or {}).get('outputs'))}
        if node.get('result') == 'skipped':
            row['skipped_because'] = skip_reason(name, needs, context)
        if attempt and state.get('stages', {}).get(stage):
            attempts = state['stages'][stage]
            row['attempt_transitions'] = attempts[attempt - 1] if 0 < attempt <= len(attempts) else None
        if attempt and action == 'plan':
            manifest = rec.run('plan_counts_%s_%d' % (stage, attempt), lambda st=stage, at=attempt: src.read_json(
                'environments/%s/chains/%s/%s/plan/%d/plan-evidence.json' % (env, chain, st, at)), {}) or {}
            counts = manifest.get('counts')
            if isinstance(counts, dict) and all(type(counts.get(k)) is int for k in ('create', 'update', 'delete', 'no-op')):
                row['plan_action_counts'] = {k: counts[k] for k in ('create', 'update', 'delete', 'no-op')}
            if manifest.get('recovery_plan_gate') in ('passed', 'not_applicable'):
                row['recovery_plan_gate'] = manifest['recovery_plan_gate']
        if attempt:
            row['evidence_prefix'] = 'environments/%s/chains/%s/%s/%s/%d/' % (env, chain, stage, 'plan' if action == 'prepare-review' else action, attempt)
            row['retained_files'] = sorted(objects.get((stage, action, attempt), []))[:60]
            if action in ('deploy', 'recover', 'teardown', 'pause', 'resume', 'journey', 'verify', 'reapply') and generation:
                claims = claim_ids(chain, env, generation, stage, attempt)
                checked = {a: head_state(rec, 'claim_check', lambda i=i: src.head('environments/%s/execution-claims/%s.json' % (env, i))) for a, i in claims.items()}
                row['claim'] = [{'action': a, 'id': claims[a]} for a, v in sorted(checked.items()) if v is True]
                unknown = sorted(a for a, v in checked.items() if v is None)
                if unknown:
                    row['claim_unknown'] = unknown                        # unreadable, not missing: never reported as "no claim"
        stages.append(row)
    doc = {'schema': 1, 'environment': env, 'profile': context.get('profile'), 'chain_id': chain, 'deployment_generation': generation,
           'commit': context.get('commit'), 'run': {'id': context.get('run_id'), 'attempt': context.get('run_attempt'), 'repository': context.get('repository')},
           'collected_at': now.strftime('%Y-%m-%dT%H:%M:%SZ'), 'diagnostic_mode': context.get('diagnostic'), 'stages': stages}
    doc.update(first_failure(stages))
    doc['recovery'] = recovery(needs, stages, rec, src, env, chain)
    doc['bindings'] = bindings(env, chain, generation, src, rec)
    doc['teardown'] = teardown(needs, state, stages)
    doc['inventory'] = rec.run('inventory', lambda: src.inventory(), None) or {'observed': False}
    unknown = object()
    ownership = rec.run('ownership', src.ownership, unknown)
    if ownership is unknown:
        status, owner_chain = 'unknown', None                              # unreadable is not absent
    else:
        status, owner_chain = (ownership or {}).get('status', 'held' if ownership else 'absent'), (ownership or {}).get('chain_id')
    guard = head_state(rec, 'guard_check', lambda: src.head('guards/environments/%s.lock' % env, bucket=context.get('state_bucket')))
    doc['release'] = {'ownership_status': status, 'ownership_chain': owner_chain,
                      'guard_state': 'present' if guard is True else 'absent' if guard is False else 'unknown'}
    live = rec.run('live_values', src.live_values, None)
    if live is None:                                  # without them the stored detail is masked only by patterns: say so
        rec.add('live_value_masking', 'could_not_run', 'live_values_unavailable')
    doc['failure_window'] = failure_window(needs, stages, rec, src, env, chain)
    doc['diagnostics'] = rec.report()
    return doc, list(live or [])                      # the values go to the writer for masking only; they are not part of the document


LAYERS = {'istio_envoy_handled', 'nginx_answered_no_envoy_header', 'layer_not_identified'}
FORM_WAITS = {'present_immediately', 'present_after_wait', 'absent_after_wait', 'not_waited', 'check_failed'}
SITE_LABELS = {'admin', 'prereg', 'keycloak_admin_console'}
HOP_LABELS = {None, 'front_nginx_server_name', 'gateway_host', 'virtualservice_host', 'virtualservice_destination', 'backend_service',
              'ready_endpoints', 'unknown_gateway_table_unreadable', 'unknown_virtualservice_table_unreadable', 'unknown_endpoints_table_unreadable'}
JOURNEY_PATHS = {'/', '/admin-ui/', '/pre-registration-ui/', '/auth/admin/master/console/', '/admin/master/console/', '/auth/'}
TABLE_STATES = {'ok', 'failed', 'empty', 'truncated', 'not_collected'}


def failure_window(needs, stages, rec, src, env, chain):
    """What the journey and the routing tables showed while the cluster was still up. Read only when the journey or verification failed
    or the routing diagnostic ran; every field is a number, a label from a fixed set or a boolean, never a header value or page text.
    Anything that could not be read is listed in `unavailable`, never reported as a clean result."""
    ran = (needs.get('routing_diag') or {}).get('result') not in (None, 'skipped')
    journey_failed = any(r['job'] in ('vpn_journey', 'verify') and r['result'] == 'failure' for r in stages)
    if not (ran or journey_failed):
        return None
    base = 'environments/%s/chains/%s/vpn-journey/' % (env, chain)
    out = {'unavailable': []}
    record = rec.run('journey_record', lambda: src.read_json(base + 'diagnostics/1/journey-record.json'), None)
    if isinstance(record, dict):
        sites = []
        for site in record.get('sites') or []:
            sites.append({'site': site.get('site'), 'deployed_by_profile': site.get('deployed_by_profile'),
                          'sign_in': site.get('sign_in'), 'sign_in_form_presented': site.get('sign_in_form_presented'),
                          'candidates': [{k: c.get(k) for k in ('path', 'status', 'layer', 'envoy_header_present', 'body_bytes', 'form_wait', 'sign_in_form_present')}
                                         for c in (site.get('candidates') or [])[:8] if isinstance(c, dict)]})
        out['journey'] = sites[:4]
    else:
        out['journey'] = None
        out['unavailable'].append('journey_record')
    if ran:
        findings = rec.run('routing_findings', lambda: src.read_json(base + 'net-diagnostics/1/routing-findings.json'), None)
        if isinstance(findings, dict):
            out['routing'] = {'table_status': findings.get('table_status'),
                              'first_hop_not_seen': {h.split('.', 1)[0]: v.get('first_hop_not_seen') for h, v in (findings.get('hosts') or {}).items() if isinstance(v, dict)},
                              'pod_to_service_tcp': {k: {'ran': v.get('ran'), 'tcp_connect': v.get('tcp_connect')} for k, v in (findings.get('pod_to_service_tcp') or {}).items()},
                              'pod_dns_resolution_tested': findings.get('pod_dns_resolution_tested'),
                              'not_collected': sorted(findings.get('not_collected') or [])[:20]}
        else:
            out['routing'] = None
            out['unavailable'].append('routing_findings')
    return out


def head_state(rec, step, fn):
    """True / False / None from a tri-state existence check. An unknown answer is recorded once as a failed collection step."""
    value = rec.run(step, fn, None)
    if value not in (True, False):
        if not any(s['step'] == ds.fixed_label(step, 'step') and s['status'] == 'could_not_run' for s in rec.steps):
            rec.add(step, 'could_not_run', 'existence_unknown')
        return None
    return value


def skip_reason(name, needs, context):
    """Why a job did not run, as a fixed label."""
    if name == 'routing_diag':
        return 'journey_and_verify_did_not_fail'
    if name.startswith('net_diag_'):
        mode = context.get('diagnostic')
        if name == 'net_diag_mosip':
            return 'diagnostic_mode_not_mosip_failure_or_apply_did_not_fail' if mode == 'mosip-failure' else 'diagnostic_mode_not_mosip_failure'
        return 'diagnostic_mode_not_network'
    match = RECOVERY.match(name)
    if match:
        prior = 'mosip_apply' + ('' if match.group(2) == '1' else '_r%d' % (int(match.group(2)) - 1))
        before = (needs.get(prior) or {}).get('result')
        return {'success': 'earlier_pass_succeeded', 'skipped': 'earlier_pass_not_run'}.get(before, 'recovery_stopped_after_' + fixed(before))
    return 'upstream_condition_not_met'


def fixed(value):
    return ds.fixed_label(str(value).lower() if value else None, 'unknown')


def recovery(needs, stages, rec, src, env, chain):
    """Each MOSIP pass: its review, plan and apply results, its failure signature, and why the next pass did or did not run."""
    passes = []
    for number in range(0, 5):
        suffix = '' if number == 0 else '_r%d' % number
        apply = (needs.get('mosip_apply' + suffix) or {}).get('result')
        if apply not in ('success', 'failure', 'cancelled'):           # a pass that did not run is not a pass
            continue
        signature = None
        if apply == 'failure':
            signature = rec.run('failure_signature_%d' % (number + 1), lambda n=number: (src.read_json(
                'environments/%s/chains/%s/mosip/diagnostics/%d/failure-signature.json' % (env, chain, n + 1)) or {}).get('signature'), None)
        passes.append({'pass': number, 'attempt': number + 1, 'review': (needs.get('mosip_review' + suffix) or {}).get('result'),
                       'plan': (needs.get('mosip_plan' + suffix) or {}).get('result'), 'apply': apply,
                       'normalized_failure_signature': signature if isinstance(signature, str) and SHA.match(signature) else None})
    for index, item in enumerate(passes):
        nxt = passes[index + 1] if index + 1 < len(passes) else None
        if item['apply'] == 'success':
            item['next'] = 'none: this pass succeeded'
        elif nxt is None:
            item['next'] = 'no further pass ran' + (' (maximum of four recovery passes reached)' if item['pass'] == 4 else ' (stopped by the recovery rule, or the pass was not needed)')
        else:
            same = item['normalized_failure_signature'] and item['normalized_failure_signature'] == nxt.get('normalized_failure_signature')
            item['next'] = 'recovery pass %d ran' % nxt['pass'] + ('; the failure signature did not change' if same else '')
    return {'passes': passes, 'used': max([p['pass'] for p in passes], default=0),
            'final': (needs.get('mosip_final') or {}).get('outputs', {}).get('recovery_passes')}


def bindings(env, chain, generation, src, rec):
    """Generation and digest bindings for credentials, TLS and the caches, by name and source: never a value."""
    out = {'generation': generation}
    names = rec.run('credential_names', lambda: src.list_prefix('environments/%s/generations/%s/generated-secrets/' % (env, generation)), []) if generation else []
    out['credentials'] = {'source': 'protected store (generation-scoped)', 'present': sorted(n.rsplit('/', 1)[-1] for n in names)[:80], 'count': len(names)}
    out['tls'] = {'source': 'protected store (environment)', **(rec.run('tls_bindings', src.tls, {'observed': False}) or {'observed': False})}
    caches = rec.run('cache_bindings', lambda: src.list_prefix('environments/%s/cache/' % env), []) or []
    out['cache'] = {'source': 'protected store (environment)', 'objects': len(caches),
                    'digest_named': sorted({m.group(0) for k in caches for m in [re.search(r'[0-9a-f]{64}', k)] if m})[:20]}
    return out


def _stamp(value):
    return _time(value) if isinstance(value, str) else None


def first_failure(stages):
    """The first failure, ordered by when each job *finished failing* (its completion time), and the last stage that was healthy before
    it. Ordering is stated only when the timestamps allow it. It is marked ambiguous, with the reasons, when a failed job has no
    completion time, when two failures finish together or their runs overlap, when a successful job overlaps the first failure's run (it
    may have been unhealthy for the same cause), or when a job that ran has no timestamps at all. Start times never decide the order."""
    failed = [r for r in stages if r['result'] in ('failure', 'cancelled')]
    # A read-only diagnostic job is evidence, not a stage: its own failure is listed but never named as the first failure while a
    # real stage failed (it runs after one by construction).
    gating = [r for r in failed if r['job'] not in DIAGNOSTIC_JOBS]
    failed = gating or failed
    if not failed:
        return {'first_failure': None, 'last_healthy_before': None, 'ordering': 'clear', 'ordering_reasons': [], 'concurrent_with_first_failure': []}
    reasons = []
    ended = {r['job']: _stamp(r.get('ended_at')) for r in failed}
    if any(v is None for v in ended.values()):
        reasons.append('a failed job has no completion time: ' + ','.join(sorted(j for j, v in ended.items() if v is None))[:120])
    dated = sorted((r for r in failed if ended[r['job']] is not None), key=lambda r: ended[r['job']])
    pick = lambda r: {k: r[k] for k in ('job', 'stage', 'action', 'attempt', 'started_at', 'ended_at', 'failure_phase', 'attribution') if k in r} if r else None
    first = dated[0] if dated else failed[0]
    first_end, first_start = _stamp(first.get('ended_at')), _stamp(first.get('started_at'))
    for other in dated[1:]:
        o_start, o_end = _stamp(other.get('started_at')), ended[other['job']]
        if o_end == first_end:
            reasons.append('two failures completed at the same time: %s and %s' % (first['job'], other['job']))
        elif o_start is not None and first_end is not None and o_start < first_end:
            reasons.append('failure runs overlap: %s started before %s finished failing' % (other['job'], first['job']))
    if first_start is None:
        reasons.append('the first failure has no start time: ' + first['job'])
    concurrent, healthy = [], []
    for row in stages:
        if row['result'] != 'success' or row is first:
            continue
        r_start, r_end = _stamp(row.get('started_at')), _stamp(row.get('ended_at'))
        if r_start is None or r_end is None:
            reasons.append('a successful job has no complete timestamps: %s' % row['job'])
        elif first_start is None or first_end is None:
            continue
        elif r_end <= first_start:
            healthy.append((r_end, row))
        elif r_start < first_end:
            concurrent.append(row['job'])
    if concurrent:
        reasons.append('successful jobs overlap the first failure: ' + ','.join(sorted(concurrent))[:160])
    last = max(healthy, key=lambda item: item[0])[1] if healthy else None
    return {'first_failure': pick(first), 'last_healthy_before': pick(last), 'concurrent_with_first_failure': sorted(concurrent)[:20],
            'ordering': 'ambiguous' if reasons else 'clear', 'ordering_reasons': sorted(set(reasons))[:8]}


def teardown(needs, state, stages):
    review, plan, apply = (needs.get(n) or {} for n in ('teardown_review', 'teardown_plan', 'teardown_apply'))
    transitions = (state.get('stages', {}).get('teardown') or [[]])[-1]
    return {'review_sha256': (review.get('outputs') or {}).get('review_sha256'), 'plan_sha256': (plan.get('outputs') or {}).get('plan_sha256'),
            'review': review.get('result'), 'plan': plan.get('result'), 'apply': apply.get('result'),
            'survivor_audit': 'passed' if 'verified' in transitions else ('not_recorded' if not transitions else 'not_verified'),
            'attempt_transitions': transitions,
            'plan_action_counts': next((r.get('plan_action_counts') for r in stages if r['job'] == 'teardown_plan'), None)}


RESULTS = {'success', 'failure', 'cancelled', 'skipped', 'unknown'}
PHASE_LABELS = {label for _, label in PHASES} | {'none', 'unlocated', 'unclassified', 'ambiguous'}
STAGE_NAMES = {stage for stage, _, in JOBS.values()}
ACTION_NAMES = {action for _, action in JOBS.values()} | {'recover'}
STATUSES = {'held', 'released', 'absent', 'unknown'}
STATE_WORDS = {'present', 'absent', 'unknown'}
AUDIT = {'passed', 'not_recorded', 'not_verified'}
PROFILES = {'hackathon', 'rdi-reference'}
# The diagnostic steps this module itself names; a step label outside these families is not printed.
STEP_FAMILIES = re.compile(r'(?:journey_record|routing_findings|chain_state|jobs_api|stage_object_listing|claim_check|guard_check|ownership|inventory|live_value_masking|live_values|credential_names|'
                           r'tls_bindings|cache_bindings|failure_signature_[0-9]+|plan_counts_[a-z-]+_[0-9]+):(?:could_not_run|skipped)')
SKIP_REASONS = {'journey_and_verify_did_not_fail', 'diagnostic_mode_not_network', 'diagnostic_mode_not_mosip_failure', 'diagnostic_mode_not_mosip_failure_or_apply_did_not_fail',
                'earlier_pass_succeeded', 'earlier_pass_not_run', 'upstream_condition_not_met'}


def summary_lines(doc):
    """The public summary. Every value is a field whose source cannot carry a secret (our own constants, enumerations, digests, counts,
    timestamps and ids), checked against the shape that field must have by `diag_safety.field`; anything else prints as `?`. Free text
    (log lines, messages, error text, pod names) is not a field here. Redaction is a second layer, not the guarantee."""
    F, D = ds.field, ds.short_digest
    enum = lambda v, allowed: F('enum', v, allowed)
    lines = ['Chain evidence: environment %s, profile %s, chain %s, generation %s, commit %s, run %s attempt %s'
             % (F('environment', doc['environment']), enum(doc['profile'], PROFILES), F('chain', doc['chain_id']), F('generation', doc['deployment_generation']),
                F('commit', doc['commit'])[:12], F('int', doc['run']['id']), F('int', doc['run']['attempt'])),
             'stage action attempt result phase job duration digests(review plan bundle)']
    for row in doc['stages']:
        stage, action = enum(row['stage'], STAGE_NAMES), enum(row['action'], ACTION_NAMES)
        if row['result'] == 'skipped':
            lines.append('%s %s - skipped (%s)' % (stage, action, enum(row.get('skipped_because'), SKIP_REASONS)))
            continue
        d = row['digests']
        lines.append('%s %s %s %s %s job %s %ss r=%s p=%s b=%s' % (stage, action, F('int', row['attempt']), enum(row['result'], RESULTS), enum(row['failure_phase'], PHASE_LABELS),
                     F('int', row['job_id']), F('int', row['duration_s']), D(d.get('review_sha256')), D(d.get('plan_sha256')), D(d.get('bundle_sha256'))))
    for item in doc['recovery']['passes']:
        lines.append('mosip pass %s attempt %s: review %s plan %s apply %s signature %s' % (F('int', item['pass']), F('int', item['attempt']), enum(item['review'], RESULTS),
                     enum(item['plan'], RESULTS), enum(item['apply'], RESULTS), D(item['normalized_failure_signature'])))
    if doc.get('first_failure'):
        f, h = doc['first_failure'], doc.get('last_healthy_before') or {}
        lines.append('first failure (by completion time): %s %s attempt %s finished %s phase %s; last healthy before it: %s ended %s; ordering %s%s' % (
            enum(f['stage'], STAGE_NAMES), enum(f['action'], ACTION_NAMES), F('int', f['attempt']), F('timestamp', f['ended_at']), enum(f['failure_phase'], PHASE_LABELS),
            enum(h.get('job'), set(JOBS) | {None}), F('timestamp', h.get('ended_at')), enum(doc.get('ordering'), {'clear', 'ambiguous'}),
            ' (%d reason(s) in the protected record)' % len(doc.get('ordering_reasons', [])) if doc.get('ordering') == 'ambiguous' else ''))
    t, i, r = doc['teardown'], doc['inventory'], doc['release']
    counts = t.get('plan_action_counts') or {}
    lines.append('teardown: review %s plan %s apply %s survivor audit %s (review %s, plan %s) action counts create=%s update=%s delete=%s' % (
        enum(t['review'], RESULTS), enum(t['plan'], RESULTS), enum(t['apply'], RESULTS), enum(t['survivor_audit'], AUDIT), D(t['review_sha256']), D(t['plan_sha256']),
        F('int', counts.get('create')), F('int', counts.get('update')), F('int', counts.get('delete'))))
    lines.append('inventory: observed=%s listing_complete=%s errors=%s owned=%s' % (enum(str(i.get('observed', True)), {'True', 'False'}), enum(str(i.get('listing_complete')), {'True', 'False', 'None'}),
                 F('int', len(i.get('errors') or [])), F('int', i.get('owned_count'))))
    lines.append('release: ownership %s guard %s' % (enum(r['ownership_status'], STATUSES), enum(r['guard_state'], STATE_WORDS)))
    b = doc['bindings']
    lines.append('bindings: credentials %s objects, tls %s, cache %s objects' % (F('int', b['credentials']['count']), 'observed' if b['tls'].get('observed', True) and len(b['tls']) > 2 else 'not observed', F('int', b['cache']['objects'])))
    window = doc.get('failure_window')
    if window:
        for site in window.get('journey') or []:
            for c in site.get('candidates') or []:
                lines.append('journey %s %s status %s layer %s envoy=%s body_bytes=%s form_wait %s profile_deploys=%s' % (
                    enum(site.get('site'), SITE_LABELS), enum(c.get('path'), JOURNEY_PATHS | {None}), F('int', c.get('status')), enum(c.get('layer'), LAYERS | {None}),
                    enum(str(c.get('envoy_header_present')), {'True', 'False', 'None'}), F('int', c.get('body_bytes')), enum(c.get('form_wait'), FORM_WAITS | {None}),
                    enum(str(site.get('deployed_by_profile')), {'True', 'False', 'None'})))
        routing = window.get('routing')
        if routing:
            lines.append('routing tables: ' + ' '.join('%s=%s' % (enum(k, set(TABLE_STATES) | {'gateways', 'virtualservices', 'services', 'endpoints', 'ingress-pods', 'nginx-front'}),
                         enum(v, TABLE_STATES)) for k, v in sorted((routing.get('table_status') or {}).items())))
            lines.append('routing first hop not seen: ' + ' '.join('%s=%s' % (enum(k, {'api', 'prereg', 'pmp', 'admin', 'iam', 'esignet', 'minio', 'postgres'}), enum(v, HOP_LABELS))
                         for k, v in sorted((routing.get('first_hop_not_seen') or {}).items())))
            lines.append('routing not collected: %s; pod DNS resolution tested: %s' % (F('int', len(routing.get('not_collected') or [])),
                         enum(str(routing.get('pod_dns_resolution_tested')), {'True', 'False', 'None'})))
        if window.get('unavailable'):
            lines.append('failure window unavailable: ' + ' '.join(x for x in window['unavailable'] if x in ('journey_record', 'routing_findings')))
    d = doc['diagnostics']
    lines.append('collection %s; diagnostic steps not ok: %s %s' % ('complete' if d['collection_complete'] else 'INCOMPLETE', F('int', d['not_ok']),
                 ' '.join(x for x in d['skipped_or_failed'][:12] if STEP_FAMILIES.fullmatch(x))))
    lines.append('detail (protected): %s' % ('stored' if str(doc.get('stored_at', '')).startswith('environments/') else 'not stored'))
    return lines


def store_detail(doc, store, env, chain, run_id, live_values=()):
    """Write the detailed record once under the chain in the protected store (SSE-KMS). Returns the key, or raises."""
    key = 'environments/%s/chains/%s/evidence/%s/chain-evidence.json' % (env, chain, run_id)
    body = ds.cap_json(doc, live_values=live_values)
    store.client.put_object(Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Key=key, Body=body, ContentType='application/json',
                            IfNoneMatch='*', ServerSideEncryption='aws:kms', SSEKMSKeyId=store.kms_key_arn)
    return key


class AwsSources(Sources):
    """The real read-only sources, over the protected store client and the GitHub API."""
    def __init__(self, store, env, chain, run_id, repository, config):
        self.store, self.env, self.chain, self.run_id, self.repository, self.config = store, env, chain, run_id, repository, config

    def _get(self, key):
        body = self.store.client.get_object(Bucket=self.store.bucket, ExpectedBucketOwner=self.store.account_id, Key=key)['Body']
        try:
            return body.read(1024 * 1024)
        finally:
            if hasattr(body, 'close'):
                body.close()

    def jobs(self):
        import guard_reconcile
        import subprocess

        def call(argv):
            result = subprocess.run(argv, capture_output=True, text=True)
            if result.returncode:
                raise RuntimeError('jobs')
            return result.stdout
        return guard_reconcile.fetch_jobs(call, self.repository, self.run_id)

    def state(self):
        import chain_state_store
        s = self.store
        return chain_state_store.ChainStateStore(s.client, s.bucket, s.account_id, s.kms_key_arn, self.env, self.chain,
                                                 storage_protection_verifier=s.storage_protection_verifier).read()[0]

    def ownership(self):
        """The ownership record, None only when it is confirmed absent; any other failure raises (recorded as unknown by the caller)."""
        key = 'environments/%s/chain-ownership.json' % self.env
        if self.head(key) is False:
            return None
        return json.loads(self._get(key))

    def read_json(self, key):
        return json.loads(self._get(key))

    def list_prefix(self, prefix):
        keys, markers = [], {}
        for _ in range(50):
            page = self.store.client.list_object_versions(Bucket=self.store.bucket, ExpectedBucketOwner=self.store.account_id, Prefix=prefix, **markers)
            keys += [v['Key'] for v in page.get('Versions', []) if v.get('IsLatest')]
            if not page.get('IsTruncated'):
                return keys
            markers = {'KeyMarker': page.get('NextKeyMarker'), 'VersionIdMarker': page.get('NextVersionIdMarker')}
        raise RuntimeError('listing too long')

    NOT_FOUND = ('404', 'NoSuchKey', 'NotFound')

    def head(self, key, bucket=None):
        try:
            self.store.client.head_object(Bucket=bucket or self.store.bucket, ExpectedBucketOwner=self.store.account_id, Key=key)
            return True
        except Exception as error:
            # Only a confirmed "not found" is absent. AccessDenied, throttling, timeouts and everything else are unknown.
            return False if getattr(error, 'code', None) in self.NOT_FOUND else None

    def tls(self):
        import tls_store
        config, selected = self.config, self.config['environments'][self.env]
        out = {}
        for cluster in tls_store.CLUSTERS[selected['profile']]:
            cert, key = tls_store.read_pair(self.store.client, self.store.bucket, self.store.account_id, self.env, cluster)
            ends = tls_store.not_after(cert)
            out[cluster] = {'cert_sha256': hashlib.sha256(cert).hexdigest(), 'not_after': ends.strftime('%Y-%m-%dT%H:%M:%SZ'),
                            'days_left': (ends - dt.datetime.now(dt.timezone.utc)).days}
        return out

    def live_values(self):
        """Every generated-secret value of this generation (whole objects and their string leaves), bounded. Held in memory to mask only."""
        generation = (self.state() or {}).get('deployment_generation')
        values = set()
        for key in self.list_prefix('environments/%s/generations/%s/generated-secrets/' % (self.env, generation))[:200]:
            raw = self._get(key).decode('utf-8', 'replace')
            values.add(raw.strip())
            try:
                stack = [json.loads(raw)]
            except ValueError:
                continue
            while stack:
                item = stack.pop()
                if isinstance(item, dict):
                    stack.extend(item.values())
                elif isinstance(item, list):
                    stack.extend(item)
                elif isinstance(item, str):
                    values.add(item)
        return sorted(v for v in values if 6 <= len(v) <= 4096)[:400]

    def inventory(self):
        import aws_inventory
        result = aws_inventory.inventory(self.env, self.config, aws_inventory.cli(self.config['aws']['region']),
                                         binding={'chain_id': self.chain, 'run_id': str(self.run_id)})
        return dict(result, observed=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    import credential_redaction
    credential_redaction.configure_or_protected()
    env = os.environ
    exit_code = 0
    try:                                                            # nothing below may fail the run: report and carry on
        import chain_authorization_dispatch as dispatch
        import kit_environments as ke
        config = ke.load()
        needs = json.loads(env.get('NEEDS_JSON') or '{}')
        context = {'environment': args.environment, 'chain_id': args.chain_id, 'profile': config['environments'][args.environment]['profile'],
                   'commit': env.get('GITHUB_SHA'), 'run_id': env.get('GITHUB_RUN_ID'), 'run_attempt': env.get('GITHUB_RUN_ATTEMPT'),
                   'repository': env.get('GITHUB_REPOSITORY'), 'diagnostic': env.get('KIT_DIAGNOSTIC'),
                   'state_bucket': config['aws']['state_bucket']}
        store = dispatch.authorization_store(args.environment, config)
        src = AwsSources(store, args.environment, args.chain_id, env.get('GITHUB_RUN_ID'), env.get('GITHUB_REPOSITORY'), config)
        doc, live = build_with_live(context, needs, src)
        try:
            doc['stored_at'] = store_detail(doc, store, args.environment, args.chain_id, env.get('GITHUB_RUN_ID'), live)
        except Exception as error:
            doc['stored_at'] = 'not stored (%s)' % ds.fixed_label(type(error).__name__.lower(), 'error')
        text = ds.public_lines(summary_lines(doc), live_values=live)
    except Exception as error:
        text = 'Chain evidence could not be built (%s). Recovery, teardown, inventory and release are unaffected.' % ds.fixed_label(type(error).__name__.lower(), 'error')
        exit_code = 0
    print(text)
    path = env.get('GITHUB_STEP_SUMMARY')
    if path:
        with open(path, 'a', encoding='utf-8') as stream:
            stream.write('## Chain evidence\n\n```\n' + text + '\n```\n')
    return exit_code


if __name__ == '__main__':
    sys.exit(main())

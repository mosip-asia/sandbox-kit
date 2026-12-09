#!/usr/bin/env python3
"""Print a bounded, credential-masked cluster failure tail and retain full output with SSE-KMS."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_stage_interface
import chain_stage_output
import diag_safety as ds
import kit_environments as ke
import mosip_recovery
import public_facts
import credential_redaction
from credential_redaction import mask
from credential_redaction import values_by_secret_name
from reference_runtime import _sensitive_plan_values, read_bound

MAX_REVIEW_FILE_BYTES = 8 * 1024 * 1024


def credential_values(review_path, stage, plan_path=None):
    """Find live credentials by Terraform sensitivity marks and secret-named inputs."""
    values = set()
    if review_path:
        review_raw = Path(review_path).read_bytes()
        review = json.loads(review_raw)
        candidate = review.get('stages', {}).get(stage, {})
        tfvars_path = candidate.get('tfvars_path')
        tfvars_sha = candidate.get('tfvars_sha256')
        if tfvars_path and tfvars_sha:
            tfvars = json.loads(read_bound(tfvars_path, tfvars_sha))
            values.update(values_by_secret_name(tfvars))
        for row in candidate.get('bound_files', []):
            path = Path(row['path'])
            if path.suffix.lower() != '.json' or not path.is_file() or path.stat().st_size > MAX_REVIEW_FILE_BYTES:
                continue
            raw = read_bound(path, row['sha256'], private=row.get('private', True))
            try:
                values.update(values_by_secret_name(json.loads(raw)))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
    if plan_path and Path(plan_path).is_file():
        plan = json.loads(Path(plan_path).read_bytes())
        values.update(credential_redaction.marked_values(_sensitive_plan_values(plan)))
    for name in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN',
                 'KIT_WIREGUARD_CONFIG', 'GITHUB_TOKEN'):
        if os.environ.get(name):
            values.add(os.environ[name])
    return tuple(sorted(values, key=len, reverse=True))


def _phase_files(commands, stage, skipped=None):
    """The failed command receipts of the stage, oldest first. A receipt that cannot be read (truncated by a runner that died while writing it, not JSON,
    not an object) is skipped and its NAME is appended to `skipped`, never its content: one broken receipt must not hide the stage log that holds the failure."""
    phases = []
    for receipt in commands.glob(stage + '-*.json'):
        try:
            state = json.loads(receipt.read_bytes())
            failed = isinstance(state, dict) and state.get('status') in ('failed', 'timed-out')
        except (OSError, ValueError):
            if skipped is not None:
                skipped.append(receipt.name)
            continue
        if failed:
            phases.append((receipt.stem, receipt))
    phases.sort(key=lambda item: item[1].stat().st_mtime_ns)
    return phases


def collect_diagnostics(log_root, stage):
    """Collect workflow logs and outputs for the failed plan or apply phase."""
    log_root = Path(log_root)
    commands = log_root / 'commands'
    files = {}
    for name in ('init.log', 'init-machines.log', 'network.log', 'stage.log', 'inspection.log', 'masterdata.log', 'preflight.log'):
        path = log_root / name
        if path.is_file() and path.stat().st_size:
            files[name] = path.read_bytes()
    # Host transport keeps each remote operation in its private command work
    # directory. This log contains failed subprocess stderr as well as the
    # command receipt, so keep it with the same chain-scoped protected bundle.
    host_operations = commands / 'hosts' / 'operations.log'
    if stage == 'hosts' and host_operations.is_file() and host_operations.stat().st_size:
        files['hosts/operations.log'] = host_operations.read_bytes()
    skipped = []
    phases = _phase_files(commands, stage, skipped)
    if skipped:
        files['collection-notes.txt'] = ('Command receipts that could not be read and were skipped (names only): %s\n' % ', '.join(sorted(skipped))).encode()
    if phases:
        name, receipt = phases[-1]
        files['phase.json'] = receipt.read_bytes()
        for suffix in ('stdout', 'stderr'):
            path = commands / (name + '.' + suffix)
            if path.is_file() and path.stat().st_size:
                files['phase.' + suffix] = path.read_bytes()
    for name in ('logging-initializer.json', 'logging-initializer.log'):
        path = commands / name
        if path.is_file() and path.stat().st_size:
            files[name] = path.read_bytes()
    if not files:
        raise ValueError('No cluster failure output was retained by the runner')
    return files


def istio_routes(gateways_raw, virtualservices_raw):
    """The routing facts a 404 on a host needs, as JSON bytes: each Gateway's selector, ports and hosts, each VirtualService's hosts, gateways and
    destinations. A read that failed or cannot be parsed is said, not hidden."""
    def items(raw, kind):
        try:
            return json.loads(raw).get('items', []), None
        except Exception:
            return [], kind + ' could not be read'
    gateways, gateway_error = items(gateways_raw, 'Gateways')
    routes, route_error = items(virtualservices_raw, 'VirtualServices')
    result = {'gateways': [], 'virtualservices': []}
    for row in gateways:
        metadata, spec = row.get('metadata') or {}, row.get('spec') or {}
        result['gateways'].append({'namespace': metadata.get('namespace'), 'name': metadata.get('name'), 'selector': spec.get('selector'),
                                   'servers': [{'port': (s.get('port') or {}).get('number'), 'protocol': (s.get('port') or {}).get('protocol'), 'hosts': s.get('hosts')}
                                               for s in spec.get('servers') or [] if isinstance(s, dict)]})
    for row in routes:
        metadata, spec = row.get('metadata') or {}, row.get('spec') or {}
        destinations = [(r.get('destination') or {}).get('host') for h in spec.get('http') or [] if isinstance(h, dict) for r in h.get('route') or []
                        if isinstance(r, dict)]
        prefixes = [((m.get('uri') or {}).get('prefix') or (m.get('uri') or {}).get('exact')) for h in spec.get('http') or [] if isinstance(h, dict)
                    for m in h.get('match') or [] if isinstance(m, dict)]
        result['virtualservices'].append({'namespace': metadata.get('namespace'), 'name': metadata.get('name'), 'hosts': spec.get('hosts'),
                                          'gateways': spec.get('gateways'), 'match': prefixes, 'destinations': destinations})
    errors = [e for e in (gateway_error, route_error) if e]
    if errors:
        result['errors'] = errors
    return (json.dumps(result, indent=1, sort_keys=True) + '\n').encode()


def collect_stage_workload_diagnostics(review_path, plan_path, log_root, stage):
    """Describe incomplete Jobs and not-ready pods in the reviewed stage namespaces."""
    review = json.loads(Path(review_path).read_bytes())
    stage_review = review.get('stages', {}).get(stage, {})
    kube = stage_review.get('bootstrap', {}).get('kubernetes', {})
    kubeconfigs = kube.get('kubeconfigs', {})
    # A selection stage carries the Main handoff alone; a reference stage carries Main and Observation. The stage's own cluster is
    # read: Observation for the observation stage, Main for every other. The other handoff is never used.
    cluster = 'observ' if stage == 'observation' else 'main'
    if set(kubeconfigs) not in ({'main'}, {'main', 'observ'}) or cluster not in kubeconfigs or not isinstance(stage_review.get('bound_files'), list):
        raise ValueError('Reviewed cluster handoff required for workload diagnostics')
    bound = {(str(Path(row['path']).absolute()), row['sha256']) for row in stage_review['bound_files']}
    kubectl, kubeconfig = kube.get('kubectl'), kubeconfigs[cluster]
    if not all(isinstance(row, dict) and
               (str(Path(row['path']).absolute()), row['sha256']) in bound
               for row in (kubectl, kubeconfig)):
        raise ValueError('Workload diagnostics tools are not bound by the stage review')
    read_bound(kubectl['path'], kubectl['sha256'], private=False)
    read_bound(kubeconfig['path'], kubeconfig['sha256'])

    plan = json.loads(Path(plan_path).read_bytes())
    if not isinstance(plan.get('resource_changes'), list):
        raise ValueError('Reviewed stage plan required to identify its namespaces')
    namespaces = set()
    for row in plan['resource_changes']:
        after = row.get('change', {}).get('after') or {}
        if row.get('type') == 'helm_release' and isinstance(after.get('namespace'), str):
            namespaces.add(after['namespace'])
        metadata = after.get('metadata')
        if isinstance(metadata, list):
            metadata = metadata[0] if metadata else {}
        if isinstance(metadata, dict):
            namespace = metadata.get('namespace')
            if isinstance(namespace, str):
                namespaces.add(namespace)
            elif row.get('type') == 'kubernetes_namespace_v1' and isinstance(metadata.get('name'), str):
                namespaces.add(metadata['name'])
    if not namespaces or any(not re.fullmatch(r'[a-z0-9](?:[-a-z0-9]*[a-z0-9])?', n) for n in namespaces):
        raise ValueError('Stage plan does not contain a safe namespace set')

    from reference_runtime import Commands, next_read_phase
    commands = Commands(Path(log_root) / 'commands' / 'diagnostics',
                        review['expires_at'], review['environment'])
    base = [kubectl['path'], '--kubeconfig=' + str(Path(kubeconfig['path']).absolute()),
            '--request-timeout=30s']
    files = {}

    def call(arguments, timeout=60):
        phase = next_read_phase(commands, 'diag')
        try:
            return commands.invoke(phase, base + arguments, timeout=timeout)
        except Exception as exc:
            output = ('Command failed: %s: %s\n' % (type(exc).__name__, str(exc)[:200])).encode()
            for suffix in ('stdout', 'stderr'):
                path = commands.work / (phase + '.' + suffix)
                if path.is_file():
                    output += path.read_bytes()
            return output

    summaries = []
    namespace_status = []
    budget = LogBudget()
    for namespace in sorted(namespaces):
        jobs_raw = call(['get', 'jobs', '-n', namespace, '-o', 'json'])
        pods_raw = call(['get', 'pods', '-n', namespace, '-o', 'json'])
        events_raw = call(['get', 'events', '-n', namespace, '-o', 'json'])
        try:
            jobs = json.loads(jobs_raw).get('items', [])
            pods = json.loads(pods_raw).get('items', [])
            events = json.loads(events_raw).get('items', [])
        except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
            raise ValueError('Incomplete workload status response for namespace ' + namespace) from None
        namespace_status.append('%s: jobs=%d pods=%d' % (namespace, len(jobs), len(pods)))
        event_map = {}
        for event in events:
            obj = event.get('involvedObject') or {}
            name = obj.get('name')
            if not isinstance(name, str):
                continue
            event_map.setdefault(name, []).append({
                'time': event.get('lastTimestamp') or event.get('eventTime') or event.get('metadata', {}).get('creationTimestamp'),
                'type': event.get('type'), 'reason': event.get('reason'), 'count': event.get('count'),
                'message': (event.get('message') or '')[:500]})
        incomplete_jobs = set()
        for job in jobs:
            name = job.get('metadata', {}).get('name')
            if not isinstance(name, str):
                continue
            spec, status = job.get('spec') or {}, job.get('status') or {}
            completions = spec.get('completions') or 1
            succeeded = status.get('succeeded') or 0
            complete = succeeded >= completions or any(
                row.get('type') == 'Complete' and row.get('status') == 'True'
                for row in status.get('conditions', []))
            job_failed = any(row.get('type') == 'Failed' and row.get('status') == 'True'
                             for row in status.get('conditions', []))
            if complete and not job_failed:
                continue
            incomplete_jobs.add(name)
            summaries.append('%s Job %s: active=%s succeeded=%s failed=%s completions=%s' % (
                namespace, name, status.get('active', 0), succeeded, status.get('failed', 0), completions))
            key = 'workloads/%s/job-%s' % (namespace, name)
            files[key + '-describe.txt'] = call(['describe', 'job', name, '-n', namespace])
            recent = sorted(event_map.get(name, []), key=lambda row: str(row.get('time') or ''))[-20:]
            files[key + '-events.txt'] = json.dumps(recent, indent=2).encode()
            files[key + '-status.json'] = json.dumps(job_status_details(job), indent=2).encode()

        for pod in pods:
            metadata, status = pod.get('metadata') or {}, pod.get('status') or {}
            name = metadata.get('name')
            if not isinstance(name, str):
                continue
            owned_by_incomplete_job = any(
                owner.get('kind') == 'Job' and owner.get('name') in incomplete_jobs
                for owner in metadata.get('ownerReferences', []))
            phase = status.get('phase')
            ready = any(row.get('type') == 'Ready' and row.get('status') == 'True'
                        for row in status.get('conditions', []))
            if not owned_by_incomplete_job and (phase == 'Succeeded' or (phase == 'Running' and ready)):
                continue
            summaries.append('%s pod %s: phase=%s ready=%s' % (namespace, name, phase, ready))
            key = 'workloads/%s/pod-%s' % (namespace, name)
            files[key + '-describe.txt'] = call(['describe', 'pod', name, '-n', namespace])
            recent = sorted(event_map.get(name, []), key=lambda row: str(row.get('time') or ''))[-20:]
            files[key + '-events.txt'] = json.dumps(recent, indent=2).encode()
            files[key + '-termination.json'] = json.dumps(termination_details(pod), indent=2).encode()
            spec = pod.get('spec') or {}
            names = [row.get('name') for row in (spec.get('initContainers') or []) + (spec.get('containers') or []) if isinstance(row, dict) and isinstance(row.get('name'), str)]
            if not names:
                # The pod object names no container (only a test fixture or an unreadable pod): the merged tail, as before.
                fetched = call(['logs', name, '-n', namespace, '--all-containers=true', '--prefix=true', '--tail=%d' % LOG_FETCH_LINES])
                scanned = b''
            else:
                fetched, manifest, scanned = _container_logs(call, files, key, name, namespace, names, pod, budget)
                files[key + '-logs.json'] = json.dumps(manifest, indent=2, sort_keys=True).encode()
            files[key + '-log.txt'] = bound_log(fetched)
            files[key + '-errors.txt'] = error_lines(scanned or fetched)
    if stage in ('platform', 'mosip'):
        # What routes the cluster's hosts: every Istio Gateway and VirtualService (names, selectors, hosts, destinations; never a value of a Secret).
        # Non-gating: every read says what it could not do, and nothing here can stop the retention, teardown, inventory or release that follow.
        try:
            files['routing/istio-routes.json'] = istio_routes(call(['get', 'gateways.networking.istio.io', '-A', '-o', 'json']),
                                                             call(['get', 'virtualservices.networking.istio.io', '-A', '-o', 'json']))
            files['routing/keycloak-status.txt'] = call(['get', 'pods,services,endpoints', '-n', 'keycloak', '-o', 'wide'])
            files['routing/istio-system-services.txt'] = call(['get', 'services', '-n', 'istio-system', '-o', 'wide'])
        except Exception as exc:
            files['routing/collection-error.txt'] = ('Routing facts could not be collected: %s\n' % type(exc).__name__).encode()
    files['workloads/incomplete-status.txt'] = ('\n'.join(summaries) if summaries else
                                                 'No failed or incomplete Jobs, or failed or not-ready pods found.').encode()
    files['workloads/namespace-status.txt'] = ('\n'.join(namespace_status)).encode()
    return files



_BOX = re.compile(r'^[\s│╷╵╶╴├└┌─]+')
_ANSI_CODES = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
MAX_WORKLOADS = 12
MAX_PUBLIC_BYTES = 60000


LOG_FETCH_LINES = 300            # fetched (no byte limit: `kubectl logs --limit-bytes` returns the FIRST bytes, which cut the final error off)
LOG_KEEP_LINES = 60              # the last lines retained in the pod's log file
LOG_LINE_HEAD, LOG_LINE_TAIL = 450, 200   # one very long line (a JSON log record with a stack trace) keeps its start and its end
LOG_FILE_CAP = 24000             # bytes retained per file: the END of the log
ERROR_LINE = re.compile(r'(?i)\b(ERROR|FATAL|Exception|Caused by|panic|Traceback)\b|error:|failed')
ERROR_LINES_KEPT = 15


LOG_CAP_BYTES = 100 * 1024 * 1024  # per container: the whole available log up to this size; beyond it the END is kept and the cut is reported
LOG_TOTAL_BUDGET = 400 * 1024 * 1024   # all full logs of one collection together: past it a container gets only its last lines, and the report says so
LOG_COLLECTION_SECONDS = 540       # the whole log collection: past it nothing more is read (the failing step is bounded at 15 minutes and must still retain and let cleanup follow)
LOG_CALL_SECONDS = 120             # one `kubectl logs` read (the server request timeout is raised to match)
FULL_LOG_SUFFIXES = ('.current.log', '.previous.log')     # never `-log.txt`: the failure signature reads only the bounded `-log.txt` files, and the public tail skips these


class LogBudget:
    """Bounds the whole log collection by bytes and by time, so it can never starve the retention or the cleanup that follows a failure."""
    def __init__(self, total=LOG_TOTAL_BUDGET, seconds=LOG_COLLECTION_SECONDS, clock=None):
        import time
        self.clock = clock or time.monotonic
        self.left = total
        self.deadline = self.clock() + seconds

    def out_of_time(self):
        return self.clock() >= self.deadline

    def out_of_bytes(self):
        return self.left <= 0

    def take(self, size):
        self.left -= size


def cap_log(raw, cap=LOG_CAP_BYTES):
    """(data, info) for one container log. The whole log when it fits; otherwise the LAST `cap` bytes, cut at a line boundary, behind an explicit notice.

    `info` always says what happened: the original size, the bytes kept, whether it was truncated, and whether the read itself failed."""
    size = len(raw)
    failed = raw.startswith(b'Command failed:')
    if size <= cap:
        return raw, {'bytes': size, 'kept_bytes': size, 'truncated': False, 'read_failed': failed}
    tail = raw[-cap:]
    cut = tail.find(b'\n')
    if 0 <= cut < len(tail) - 1:
        tail = tail[cut + 1:]                              # begin on a whole line; a single giant line is kept as it is
    notice = ('[LOG TRUNCATED: this container log is %d bytes and the cap is %d bytes; only the LAST %d bytes are kept; the first %d bytes are not retained]\n'
              % (size, cap, len(tail), size - len(tail))).encode()
    return notice + tail, {'bytes': size, 'kept_bytes': len(tail), 'truncated': True, 'read_failed': failed}


def _cap_line(line):
    if len(line) <= LOG_LINE_HEAD + LOG_LINE_TAIL + 50:
        return line
    return '%s ...[%d characters cut]... %s' % (line[:LOG_LINE_HEAD], len(line) - LOG_LINE_HEAD - LOG_LINE_TAIL, line[-LOG_LINE_TAIL:])


def bound_log(raw):
    """The END of a pod log, bounded: the last lines, each capped but keeping its start and end, and the last bytes of the whole."""
    lines = [_cap_line(line) for line in raw.decode('utf-8', 'replace').splitlines()[-LOG_KEEP_LINES:]]
    data = ('\n'.join(lines) + '\n').encode()
    return data if len(data) <= LOG_FILE_CAP else b'[earlier output cut]\n' + data[-LOG_FILE_CAP:]


def error_lines(raw):
    """The last error-looking lines of the fetched log (each capped), so an error that is not among the last lines still shows."""
    found = [_cap_line(line) for line in raw.decode('utf-8', 'replace').splitlines() if ERROR_LINE.search(line)]
    return ('\n'.join(found[-ERROR_LINES_KEPT:]) + '\n').encode() if found else b'No error-looking line in the fetched log.\n'


def termination_details(pod):
    """Per container: state, last termination (exit code, reason, message, signal, times) and restarts, from the pod object. No log content."""
    status = pod.get('status') or {}
    def one(row):
        def terminated(state):
            item = (state or {}).get('terminated')
            return None if not isinstance(item, dict) else {key: (str(item[key])[:500] if key == 'message' else item[key])
                                                           for key in ('exitCode', 'reason', 'message', 'signal', 'startedAt', 'finishedAt') if key in item}
        state = row.get('state') or {}
        return {'name': row.get('name'), 'ready': row.get('ready'), 'restartCount': row.get('restartCount'),
                'state': next(iter(state), None), 'terminated': terminated(state), 'lastTerminated': terminated(row.get('lastState'))}
    return {'phase': status.get('phase'), 'reason': status.get('reason'), 'message': str(status.get('message') or '')[:500],
            'containers': [one(row) for row in status.get('containerStatuses', []) if isinstance(row, dict)],
            'initContainers': [one(row) for row in status.get('initContainerStatuses', []) if isinstance(row, dict)]}


def job_status_details(job):
    spec, status = job.get('spec') or {}, job.get('status') or {}
    return {'backoffLimit': spec.get('backoffLimit'), 'completions': spec.get('completions'), 'activeDeadlineSeconds': spec.get('activeDeadlineSeconds'),
            'active': status.get('active'), 'succeeded': status.get('succeeded'), 'failed': status.get('failed'), 'startTime': status.get('startTime'),
            'completionTime': status.get('completionTime'),
            'conditions': [{key: (str(row.get(key))[:500]) for key in ('type', 'status', 'reason', 'message', 'lastTransitionTime') if key in row}
                           for row in status.get('conditions', []) if isinstance(row, dict)]}


def _clean(line):
    return _BOX.sub('', _ANSI_CODES.sub('', line)).rstrip()


def _containers(describe):
    """Per container: state, reason, last termination reason and exit code, restarts and readiness, from `kubectl describe pod`."""
    containers, current, section = [], None, None
    for raw in describe.splitlines():
        line = raw.rstrip()
        match = re.match(r'^  ([A-Za-z0-9_.-]+):\s*$', line)
        if match and section in ('Containers', 'Init Containers'):
            current = {'name': match.group(1)}
            containers.append(current)
            continue
        header = re.match(r'^(Containers|Init Containers|Conditions|Events|Volumes|Node-Selectors|Tolerations):', line)
        if header:
            section, current = header.group(1), None
            continue
        if current is None:
            continue
        field = re.match(r'^    (State|Last State|Ready|Restart Count):\s*(\S.*)?$', line)
        if field:
            current['_pending'] = field.group(1)
            key = {'State': 'state', 'Last State': 'last_state', 'Ready': 'ready', 'Restart Count': 'restart_count'}[field.group(1)]
            value = (field.group(2) or '').split()[0] if field.group(2) else None
            current[key] = int(value) if key == 'restart_count' and value and value.isdigit() else value
            continue
        detail = re.match(r'^      (Reason|Exit Code|Signal|Started|Finished):\s*(.*)$', line)
        if detail and current.get('_pending') in ('State', 'Last State'):
            prefix = 'last_' if current['_pending'] == 'Last State' else ''
            key = {'Reason': 'reason', 'Exit Code': 'exit_code', 'Signal': 'signal', 'Started': 'started', 'Finished': 'finished'}[detail.group(1)]
            value = detail.group(2).strip()
            current[prefix + key] = int(value) if key in ('exit_code', 'signal') and value.lstrip('-').isdigit() else value[:60]
    for item in containers:
        item.pop('_pending', None)
    return containers


def _terraform_errors(text, limit=5):
    """Each `Error:` with the resource address Terraform names after it (`with helm_release.x,`), bounded."""
    lines, found = [_clean(l) for l in text.splitlines()], []
    for index, line in enumerate(lines):
        if line.startswith('Error:'):
            resource = None
            for follow in lines[index + 1:index + 8]:
                match = re.match(r'^with ([A-Za-z0-9_.\[\]"-]+),', follow)
                if match:
                    resource = match.group(1)
                    break
            found.append({'error': line[:200], 'resource': resource})
    return found[:limit]


def _helm_releases(text, errors):
    names = {e['resource'].split('.', 1)[1].split('[')[0] for e in errors if e['resource'] and e['resource'].startswith('helm_release.')}
    for match in re.finditer(r'(?i)release[: ]+"?([a-z0-9][a-z0-9.-]{1,50})"?[^\n]{0,80}(?:failed|timed out|deadline exceeded|not ready)', text):
        names.add(match.group(1))
    return sorted(names)[:10]


def structured_findings(files, collected_at=None, stage=None):
    """The failure in a form two chains can be compared by: the failing resource and Helm release, the Terraform errors, and for each
    incomplete workload its containers' states, termination reasons, exit codes, restart counts and its recent events, with times."""
    # Redacted as one text first: a private key or certificate spans many lines, so a per-line pass would leave its body.
    log_text = ds.redact('\n'.join(files[n].decode('utf-8', 'replace') for n in ('phase.stderr', 'stage.log') if n in files))
    errors = _terraform_errors(log_text)
    workloads = []
    for name in sorted(files):
        match = re.match(r'^workloads/([a-z0-9-]+)/(pod|job)-(.+)-describe\.txt$', name)
        if not match:
            continue
        namespace, kind, workload = match.groups()
        events = []
        try:
            events = json.loads(files.get('workloads/%s/%s-%s-events.txt' % (namespace, kind, workload), b'[]').decode('utf-8', 'replace'))
        except ValueError:
            pass
        events = [{'time': e.get('time'), 'type': e.get('type'), 'reason': e.get('reason'), 'count': e.get('count'),
                   'message': ds.redact(str(e.get('message') or ''))[:200]} for e in events if isinstance(e, dict)][-8:]
        describe = files[name].decode('utf-8', 'replace')
        workloads.append({'namespace': namespace, 'kind': kind, 'name': workload, 'containers': _containers(describe)[:8] if kind == 'pod' else [],
                          'scheduling': [e for e in events if e['reason'] in ('FailedScheduling', 'FailedMount', 'FailedCreate', 'Evicted', 'BackOff', 'Unhealthy')][:4],
                          'events': events})
    return {'schema': 1, 'stage': stage, 'collected_at': collected_at, 'failing_resources': [e['resource'] for e in errors if e['resource']][:10],
            'helm_releases': _helm_releases(log_text, errors), 'terraform_errors': errors, 'workloads': workloads[:MAX_WORKLOADS],
            'workloads_not_listed': max(0, len(workloads) - MAX_WORKLOADS),
            'error_tail': [ds.redact(_clean(l))[:240] for l in log_text.splitlines()[-25:] if _clean(l)]}


def _read_log(call, args, budget):
    """(data, info) for one `kubectl logs` read, inside the budget.

    In time and under the byte budget: the whole log, capped per container. Out of bytes: only the last LOG_FETCH_LINES lines. Out of time: nothing is read at all.
    `info` always says which of these happened (`mode`), the original size, and whether the read itself failed."""
    if budget.out_of_time():
        return (b'[not read: the log collection time budget of %d seconds was used up]\n' % LOG_COLLECTION_SECONDS,
                {'bytes': None, 'kept_bytes': 0, 'truncated': None, 'read_failed': False, 'mode': 'not_read_deadline'})
    if budget.out_of_bytes():
        raw = call(args + ['--tail=%d' % LOG_FETCH_LINES, '--request-timeout=%ds' % LOG_CALL_SECONDS], timeout=LOG_CALL_SECONDS)
        note = b'[LOG TRUNCATED: the %d byte budget for full logs was used up; only the last %d lines are kept]\n' % (LOG_TOTAL_BUDGET, LOG_FETCH_LINES)
        info = {'bytes': None, 'kept_bytes': len(raw), 'truncated': True, 'read_failed': raw.startswith(b'Command failed:'), 'mode': 'tail_only_budget'}
        return note + raw, info
    raw = call(args + ['--request-timeout=%ds' % LOG_CALL_SECONDS], timeout=LOG_CALL_SECONDS)
    data, info = cap_log(raw)
    info['mode'] = 'full' if not info['truncated'] else 'end_kept_cap'
    budget.take(len(data))
    return data, info


def _container_logs(call, files, key, pod_name, namespace, names, pod, budget=None):
    """Per container of the pod: its whole available current log, and its previous log where the container restarted or has a recorded last termination.

    Files `<key>.<container>.current.log` and `.previous.log` (each capped at LOG_CAP_BYTES, the END kept and the cut reported inside the file and in the returned manifest),
    all inside one `budget` (bytes and time) for the whole collection. Returns the merged tail the bounded `-log.txt` is made from, the manifest, and the error-looking lines of
    the whole logs. A container that never started has no log: the read says so and is recorded."""
    budget = budget or LogBudget()
    status = pod.get('status') or {}
    states = {row.get('name'): row for row in (status.get('initContainerStatuses') or []) + (status.get('containerStatuses') or []) if isinstance(row, dict)}
    manifest, merged, errors = {}, [], []
    for cname in names:
        state = states.get(cname) or {}
        data, info = _read_log(call, ['logs', pod_name, '-n', namespace, '-c', cname], budget)
        files['%s.%s.current.log' % (key, cname)] = data
        entry = {'current': info}
        text_lines = data.decode('utf-8', 'replace').splitlines()
        merged += ['[%s/%s] %s' % (pod_name, cname, line) for line in text_lines[-LOG_FETCH_LINES:]]
        errors += ['[%s/%s] %s' % (pod_name, cname, line) for line in text_lines if ERROR_LINE.search(line)]        # the whole retained log, not only its tail
        if (state.get('restartCount') or 0) > 0 or (state.get('lastState') or {}).get('terminated'):
            before, info_previous = _read_log(call, ['logs', pod_name, '-n', namespace, '-c', cname, '--previous'], budget)
            files['%s.%s.previous.log' % (key, cname)] = before
            entry['previous'] = info_previous
        manifest[cname] = entry
    return ('\n'.join(merged) + '\n').encode(), manifest, ('\n'.join(errors) + '\n').encode() if errors else b''


def bounded_tail(files, sensitive_values, max_lines=200):
    """Return a masked command tail plus a bounded tail for every incomplete workload. Where the log is public, only the known facts of each file are given."""
    if not credential_redaction.sensitive_debug_enabled() and public_facts.required():
        rows = []
        for name, raw in files.items():
            if not name.endswith('.json') and not name.endswith(FULL_LOG_SUFFIXES) and not name.startswith('workloads/'):
                rows += ['== ' + name + ' =='] + public_facts.summary(raw.decode('utf-8', 'replace'), 40)
        return '\n'.join(rows)[-MAX_PUBLIC_BYTES:]
    sections, workload_sections = [], []
    for name, raw in files.items():
        if name.endswith('.json') or name.endswith(FULL_LOG_SUFFIXES):
            continue                       # the full per-container logs are retained, never printed
        text = raw.decode('utf-8', 'replace')
        text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', text)
        text = mask(text, sensitive_values)
        section = ['== ' + name + ' =='] + text.splitlines()
        if name.startswith('workloads/'):
            workload_sections.extend(section[-201:])
        else:
            sections.extend(section)
    # Keep the ordinary command tail bounded, and retain a bounded tail for every
    # failed Job or not-ready pod so later workloads cannot hide earlier evidence.
    # Whatever the stage left, the public text stays small: every line is also redacted (tokens, keys, URL queries, private paths),
    # at most MAX_WORKLOADS workloads are printed, and the whole is cut at MAX_PUBLIC_BYTES, with the cut said aloud.
    shown = sections[-max_lines:] + workload_sections[:MAX_WORKLOADS * 202]
    text = ds.redact('\n'.join(shown), sensitive_values)
    if len(text.encode()) > MAX_PUBLIC_BYTES:
        text = text.encode()[-MAX_PUBLIC_BYTES:].decode('utf-8', 'replace') + '\n... earlier output not shown (public limit)'
    return text


def protect_files(files, live_values=()):
    """Every collected file with its secrets masked (diag_safety.protect), whole: the default for anything retained. The unmasked diagnostic mode keeps the bytes."""
    if credential_redaction.sensitive_debug_enabled():
        return dict(files)
    return {name: ds.protect(raw.decode('utf-8', 'replace'), live_values).encode('utf-8') for name, raw in files.items()}


def retain_diagnostics(environment, chain_id, stage, attempt, files, *, store, action='diagnostics', run=None):
    """Retain complete command output under its chain diagnostics key, protected by SSE-KMS. `run` adds the workflow run's own part to the key (see chain_stage_interface.RUN_LABEL)."""
    with tempfile.TemporaryDirectory(prefix='kit-cluster-diagnostics-') as directory:
        root = Path(directory)
        names = []
        for name, raw in files.items():
            path = root / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            # A read that returned nothing (no pods yet in a namespace) is a finding, not a reason to lose the whole bundle: retention refuses empty files.
            path.write_bytes(raw or b'(no output)\n')
            path.chmod(0o600)
            names.append(name)
        extra = {} if run is None else {'run': run}
        return chain_stage_output.retain(environment, chain_id, stage, action, attempt,
                                         root, names, store=store, **extra)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--stage', choices=('hosts', 'observation', 'rancher', 'platform', 'mosip', 'capacity', 'teardown', 'pause', 'resume'), required=True)
    parser.add_argument('--attempt', type=int, required=True)
    parser.add_argument('--action', choices=('diagnostics', 'prepare-review', 'verify'), default='diagnostics')
    parser.add_argument('--review', type=Path)
    parser.add_argument('--plan-json', type=Path)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        sensitive_debug = credential_redaction.configure()
    except ValueError:
        # A diagnostic must still be collected: an invalid value keeps the protected behaviour and says so (the start of the run refuses the same value).
        credential_redaction.set_sensitive_debug(False)
        sensitive_debug = False
        print('allow_sensitive_debug_logs is not true or false: diagnostic masking stays ON.', flush=True)
    if sensitive_debug:
        print(credential_redaction.NOTICE, flush=True)
        summary = os.environ.get('GITHUB_STEP_SUMMARY')
        if summary:
            with open(summary, 'a', encoding='utf-8') as stream:
                stream.write('### ' + credential_redaction.NOTICE + '\n')
    try:
        files = collect_diagnostics(args.work, args.stage)
        if args.stage in ('observation', 'platform', 'mosip') and args.action == 'diagnostics' and args.review and args.plan_json and \
                os.environ.get('KIT_OPERATION_GUARD') != 'environment/' + args.environment:
            # Two different things. The local stage logs above are always collected and retained: they are files the failed run already wrote and need no guard.
            # The live cluster reads (workload status, Istio routes) go through the guarded command runner and are made only while the environment guard is held;
            # without it they are not attempted, and this says so rather than skipping them silently. Nothing here waits for the guard or tries to take it.
            files['workloads/live-reads-unavailable.txt'] = (
                'Live cluster reads were NOT made: the environment guard is not held by this process (KIT_OPERATION_GUARD is unset or names another scope), so the '
                'workload status and the Istio routes are unavailable. The local stage logs and findings were collected and retained.\n').encode()
        elif args.stage in ('observation', 'platform', 'mosip') and args.action == 'diagnostics' and args.review and args.plan_json:
            try:
                files.update(collect_stage_workload_diagnostics(args.review, args.plan_json, args.work, args.stage))
            except Exception as exc:
                files['workloads/diagnostic-collection-error.txt'] = (
                    'Workload diagnostics could not be collected: %s: %s\n' %
                    (type(exc).__name__, ds.redact(str(exc))[:200])).encode()
        # A set, so the WireGuard configuration can be added (the collected values were a tuple, and `.add` on it raised AttributeError whenever
        # KIT_WIREGUARD_CONFIG was set), then ordered longest first exactly as `credential_values` orders them.
        sensitive = set() if sensitive_debug else set(credential_values(args.review, args.stage, args.plan_json))
        wireguard = os.environ.get('KIT_WIREGUARD_CONFIG', '')
        if wireguard and not sensitive_debug:
            sensitive.add(wireguard)
        sensitive = tuple(sorted(sensitive, key=len, reverse=True))
        # Everything retained is masked first (live values, keys, tokens, assignments); the signature and the findings are then made from the masked text.
        files = protect_files(files, sensitive)
        if args.stage == 'mosip' and args.action == 'diagnostics':
            files[mosip_recovery.SIGNATURE_FILE] = (json.dumps(mosip_recovery.failure_signature(files), sort_keys=True) + '\n').encode()
        # Structured findings (failing resource and Helm release, Terraform errors, container states and termination reasons, events,
        # times) so two failures can be compared. An error here is recorded in the file and never stops the retention below.
        try:
            files['findings.json'] = ds.cap_json(structured_findings(files, dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), args.stage), live_values=sensitive)
        except Exception as exc:
            files['findings.json'] = ds.cap_json({'schema': 1, 'error': 'findings_failed', 'class': type(exc).__name__[:40]})
        shown = 'NOT MASKED: allow_sensitive_debug_logs is true' if sensitive_debug else 'facts only, public log' if public_facts.required() else 'live credentials masked'
        print('Stage failure output (last 200 lines, %s):' % shown, flush=True)
        print(bounded_tail(files, sensitive), flush=True)
        store = dispatch.authorization_store(args.environment, ke.load())
        # A failed verification is retained under its own action and this run's own part of the key. The verification's evidence (`verify`) and the apply's diagnostics (`diagnostics`) are written
        # once per attempt, and a repeat verify reuses its attempt: written to either of those keys the failure's files would be refused as already existing, and the facts lost.
        if args.action == 'verify':
            result = retain_diagnostics(args.environment, args.chain_id, args.stage, args.attempt,
                                        files, store=store, action='verify-diagnostics', run=chain_stage_interface.run_label())
        else:
            result = retain_diagnostics(args.environment, args.chain_id, args.stage, args.attempt,
                                        files, store=store, action=args.action)
        print(json.dumps(result, sort_keys=True))
    except Exception as exc:
        detail = getattr(exc, 'detail', None)      # a fixed-vocabulary reason (which file, why), never file content
        said = '; '.join(public_facts.facts(str(exc))) if public_facts.required() else ds.redact(str(exc))[:200]
        parser.error('Cluster diagnostics failed: ' + type(exc).__name__ + ': ' + said + (' (' + detail + ')' if detail else ''))


if __name__ == '__main__':
    main()

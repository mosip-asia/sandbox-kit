"""Bounded, read-only cluster snapshot for a selection stage: capacity, stuck pods, Jobs and warnings.

It reads the Main cluster through the reviewed kubectl and kubeconfig, summarises only names, states, reasons and
resource quantities, and never prints pod specs, environment values, Secrets or ConfigMap data. For pods that have
failed or are crash-looping it also keeps a short, redacted tail of their logs, and it lists volume claims and
storage classes, because a stuck stage is usually explained by those and not by the pod phase.
"""
import json
import re
from pathlib import Path

from credential_redaction import mask
from reference_collectors import KubernetesCollector
from reference_runtime import read_bound

LOG_PODS = 12      # at most this many failed or crash-looping pods
LOG_LINES = 30     # newest lines per pod
LOG_BYTES = 3000   # per pod, after redaction
UNITS = {'Ki': 2**10, 'Mi': 2**20, 'Gi': 2**30, 'Ti': 2**40, 'k': 10**3, 'M': 10**6, 'G': 10**9, 'T': 10**12}


def cpu(value):
    value = str(value or '0')
    return int(float(value[:-1])) if value.endswith('m') else int(float(value) * 1000)


def memory(value):
    value = str(value or '0')
    match = re.fullmatch(r'([0-9.]+)([A-Za-z]*)', value)
    if not match:
        return 0
    return int(float(match.group(1)) * UNITS.get(match.group(2), 1))


def pod_requests(pod):
    containers = pod.get('spec', {}).get('containers', [])
    init = pod.get('spec', {}).get('initContainers', [])
    total = lambda rows, key, parse: sum(parse(((c.get('resources') or {}).get('requests') or {}).get(key)) for c in rows)
    # Scheduler rule: the larger of the regular containers' sum and the biggest init container.
    biggest = lambda key, parse: max([parse(((c.get('resources') or {}).get('requests') or {}).get(key)) for c in init] or [0])
    return (max(total(containers, 'cpu', cpu), biggest('cpu', cpu)),
            max(total(containers, 'memory', memory), biggest('memory', memory)))


def redact(text):
    """Mask anything that looks like a live credential; keep the rest of the line so the error stays readable."""
    return mask(text)[-LOG_BYTES:]


def volume_rows(claims, classes):
    """Claim phase, class and size, plus the storage classes (names, provisioners and default flag only)."""
    rows = [{'namespace': c['metadata']['namespace'], 'name': c['metadata']['name'],
             'phase': c.get('status', {}).get('phase'), 'storage_class': c.get('spec', {}).get('storageClassName'),
             'request': ((c.get('spec', {}).get('resources') or {}).get('requests') or {}).get('storage')}
            for c in claims['items']]
    kinds = [{'name': c['metadata']['name'], 'provisioner': c.get('provisioner'),
              'default': (c['metadata'].get('annotations') or {}).get('storageclass.kubernetes.io/is-default-class') == 'true'}
             for c in classes['items']]
    return {'claims': rows, 'storage_classes': kinds}


def log_targets(stuck):
    """Failed, crash-looping and image-failing pods, not Pending ones (those have no logs to read)."""
    bad = ('CrashLoopBackOff', 'Error', 'CreateContainerConfigError', 'ErrImagePull', 'ImagePullBackOff')
    return [(row['namespace'], row['name']) for row in stuck
            if row['phase'] == 'Failed' or any(reason in bad for _, reason in row['waiting'])][:LOG_PODS]


def summarise(nodes, pods, jobs, events):
    live = [p for p in pods['items'] if p.get('status', {}).get('phase') not in ('Succeeded', 'Failed')]
    node_rows = []
    for node in nodes['items']:
        name = node['metadata']['name']
        mine = [p for p in live if p.get('spec', {}).get('nodeName') == name]
        requested = [pod_requests(p) for p in mine]
        allocatable = node['status']['allocatable']
        node_rows.append({
            'name': name, 'kubelet': node['status']['nodeInfo']['kubeletVersion'],
            'ready': next((c['status'] for c in node['status']['conditions'] if c['type'] == 'Ready'), None),
            'allocatable_cpu_m': cpu(allocatable['cpu']), 'allocatable_memory_bytes': memory(allocatable['memory']),
            'requested_cpu_m': sum(r[0] for r in requested), 'requested_memory_bytes': sum(r[1] for r in requested),
            'pods': len(mine)})
    stuck = []
    for pod in pods['items']:
        phase = pod.get('status', {}).get('phase')
        waiting = [(s['name'], s['state']['waiting'].get('reason')) for s in (pod.get('status', {}).get('containerStatuses') or []) +
                   (pod.get('status', {}).get('initContainerStatuses') or []) if 'waiting' in (s.get('state') or {})]
        ready = all(s.get('ready') for s in (pod.get('status', {}).get('containerStatuses') or [])) and phase == 'Running'
        if phase in ('Succeeded',) or ready:
            continue
        scheduled = next((c for c in pod.get('status', {}).get('conditions', []) if c['type'] == 'PodScheduled' and c['status'] != 'True'), None)
        stuck.append({'namespace': pod['metadata']['namespace'], 'name': pod['metadata']['name'], 'phase': phase,
                      'scheduler': (scheduled or {}).get('message', '')[:300], 'waiting': waiting[:4],
                      'restarts': sum(s.get('restartCount', 0) for s in pod.get('status', {}).get('containerStatuses') or [])})
    job_rows = [{'namespace': j['metadata']['namespace'], 'name': j['metadata']['name'],
                 'active': j.get('status', {}).get('active', 0), 'succeeded': j.get('status', {}).get('succeeded', 0),
                 'failed': j.get('status', {}).get('failed', 0),
                 'conditions': [c['type'] for c in j.get('status', {}).get('conditions', []) if c.get('status') == 'True']}
                for j in jobs['items']]
    recent = sorted(events['items'], key=lambda e: e.get('lastTimestamp') or e.get('eventTime') or '')[-40:]
    warnings = [{'namespace': e['metadata']['namespace'], 'object': e.get('involvedObject', {}).get('name'),
                 'reason': e.get('reason'), 'count': e.get('count'), 'message': (e.get('message') or '')[:300]} for e in recent]
    return {'nodes': node_rows, 'not_ready_pods': stuck, 'jobs': job_rows, 'warning_events': warnings,
            'pods_total': len(pods['items'])}


def plan_inventory(plan_document, inventory):
    """Compare planned Kubernetes objects and Helm releases with name-only live inventories."""
    if not isinstance(plan_document, dict) or not isinstance(plan_document.get('resource_changes'), list):
        raise ValueError('Saved plan resource inventory is required')
    present = {
        'kubernetes_namespace_v1': {(None, row['metadata']['name']) for row in inventory['namespaces']},
        'kubernetes_secret_v1': {(row['metadata']['namespace'], row['metadata']['name']) for row in inventory['secrets']},
        'kubernetes_config_map_v1': {(row['metadata']['namespace'], row['metadata']['name']) for row in inventory['config_maps']},
        'kubernetes_storage_class_v1': {(None, row['metadata']['name']) for row in inventory['storage_classes_raw']},
        'helm_release': {(row['namespace'], row['name']) for row in inventory['helm_releases']},
    }
    missing, unexpected, untracked, tracked = [], [], [], 0
    for change in plan_document['resource_changes']:
        resource_type = change.get('type')
        if resource_type not in present:
            untracked.append(change.get('address', 'unknown'))
            continue
        action = change.get('change', {}).get('actions', [])
        if not action or action == ['no-op']:
            continue
        target = change.get('change', {}).get('before') if action == ['delete'] else change.get('change', {}).get('after')
        metadata = (target or {}).get('metadata')
        if resource_type == 'helm_release':
            identity = ((target or {}).get('namespace'), (target or {}).get('name'))
        else:
            if isinstance(metadata, list):
                metadata = metadata[0] if metadata else {}
            identity = ((metadata or {}).get('namespace'), (metadata or {}).get('name'))
            if resource_type in ('kubernetes_namespace_v1', 'kubernetes_storage_class_v1'):
                identity = (None, identity[1])
        if not identity[1]:
            untracked.append(change.get('address', 'unknown'))
            continue
        tracked += 1
        exists = identity in present[resource_type]
        if action == ['delete']:
            if exists:
                unexpected.append(change.get('address', 'unknown'))
        elif not exists:
            missing.append(change.get('address', 'unknown'))
    result = {'planned_resources': len(plan_document['resource_changes']), 'tracked_resources': tracked,
              'untracked_resources': sorted(untracked), 'missing_resources': sorted(missing),
              'deleted_resources_still_present': sorted(unexpected), 'consistent': not missing and not unexpected}
    if not result['consistent']:
        raise ValueError('Live Kubernetes inventory differs from the saved plan')
    return result


def snapshot(review, commands, plan_document=None, cluster='main'):
    """Read one cluster. A selection review carries the Main handoff alone; a reference review carries Main and Observation, and the
    stage's own cluster is read (`cluster`). The other handoff is never used."""
    kube = review.get('bootstrap', {}).get('kubernetes', {})
    handoffs = set(kube.get('kubeconfigs', {}))
    if cluster not in ('main', 'observ') or handoffs not in ({'main'}, {'main', 'observ'}) or cluster not in handoffs:
        raise ValueError('Selected cluster kubeconfig required')
    bound = {(str(Path(row['path']).absolute()), row['sha256']) for row in review['bound_files']}
    records = [kube['kubectl'], kube['kubeconfigs'][cluster]]
    if any((str(Path(record['path']).absolute()), record['sha256']) not in bound for record in records):
        raise ValueError('Snapshot inputs are absent from the reviewed bundle')
    for record in records:
        read_bound(record['path'], record['sha256'], private=record is not kube['kubectl'])
    collector = KubernetesCollector(commands, kube['kubectl']['path'], kube['kubeconfigs'], main_only=handoffs == {'main'})
    report = summarise(collector.obj(cluster, ['get', 'nodes']), collector.obj(cluster, ['get', 'pods', '-A']),
                       collector.obj(cluster, ['get', 'jobs', '-A']),
                       collector.obj(cluster, ['get', 'events', '-A', '--field-selector', 'type=Warning']))
    namespaces = collector.obj(cluster, ['get', 'namespaces'])
    secrets = collector.obj(cluster, ['get', 'secrets', '-A'])
    config_maps = collector.obj(cluster, ['get', 'configmaps', '-A'])
    storage_classes = collector.obj(cluster, ['get', 'storageclass'])
    helm_latest = {}
    for secret in secrets.get('items', []):
        meta = secret.get('metadata', {})
        labels = meta.get('labels') or {}
        if secret.get('type') == 'helm.sh/release.v1' and labels.get('owner') == 'helm':
            row = {'namespace': meta.get('namespace'), 'name': labels.get('name'), 'status': labels.get('status'),
                   'revision': labels.get('version')}
            key = (row['namespace'], row['name'])
            try:
                revision = int(row['revision'])
            except (TypeError, ValueError):
                revision = -1
            if key not in helm_latest or revision > helm_latest[key][0]:
                helm_latest[key] = (revision, row)
    helm_releases = [row for _, row in helm_latest.values() if row['status'] == 'deployed']
    secret_rows = [{'namespace': row['metadata'].get('namespace'), 'name': row['metadata']['name'], 'type': row.get('type')}
                   for row in secrets.get('items', [])]
    config_map_rows = [{'namespace': row['metadata'].get('namespace'), 'name': row['metadata']['name']}
                       for row in config_maps.get('items', [])]
    report.update(volumes=volume_rows(collector.obj(cluster, ['get', 'pvc', '-A']), storage_classes),
                  namespaces=sorted(row['metadata']['name'] for row in namespaces.get('items', [])),
                  secrets=sorted(secret_rows, key=lambda row: (row['namespace'] or '', row['name'])),
                  config_maps=sorted(config_map_rows, key=lambda row: (row['namespace'] or '', row['name'])),
                  helm_releases=sorted(helm_releases, key=lambda row: (row['namespace'] or '', row['name'] or '')))
    if plan_document is not None:
        report['plan_comparison'] = plan_inventory(plan_document, {
            'namespaces': namespaces.get('items', []), 'secrets': secrets.get('items', []),
            'config_maps': config_maps.get('items', []), 'storage_classes_raw': storage_classes.get('items', []),
            'helm_releases': helm_releases})
    logs = {}
    for namespace, name in log_targets(report['not_ready_pods']):
        try:
            raw = collector.call(cluster, ['logs', name, '-n', namespace, '--all-containers=true', '--tail=' + str(LOG_LINES), '--limit-bytes=20000'])
            logs[namespace + '/' + name] = redact(raw.decode('utf-8', 'replace'))
        except Exception:
            logs[namespace + '/' + name] = '<no log available>'
    report['pod_logs'] = logs
    output = commands.work / 'cluster-snapshot.json'
    output.write_text(json.dumps(report, indent=2) + '\n')
    output.chmod(0o600)
    summary = {'nodes': len(report['nodes']), 'not_ready_pods': len(report['not_ready_pods']), 'jobs': len(report['jobs']),
               'namespaces': len(report['namespaces']), 'helm_releases': len(report['helm_releases']),
               'secrets': len(report['secrets']), 'pods': report['pods_total']}
    if 'plan_comparison' in report:
        summary['plan_comparison'] = report['plan_comparison']
    summary_path = commands.work / 'cluster-inspection.json'
    summary_path.write_text(json.dumps(summary, indent=2) + '\n')
    summary_path.chmod(0o600)
    return summary

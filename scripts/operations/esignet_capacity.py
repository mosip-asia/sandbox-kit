"""Conservative request-fit admission on existing nodes; never creates capacity.

This is a necessary scheduling check, not load/performance acceptance. Incoming
pod budgets include reviewed Istio overhead and explicit placement constraints.
"""
from decimal import Decimal, InvalidOperation


def quantity(value, cpu=False):
    raw = str(value)
    suffixes = {'m': Decimal('0.001')} if cpu else {
        'Ki': 1024, 'Mi': 1024**2, 'Gi': 1024**3, 'Ti': 1024**4,
        'K': 1000, 'M': 1000**2, 'G': 1000**3, 'T': 1000**4}
    multiplier = 1
    for suffix, factor in suffixes.items():
        if raw.endswith(suffix): raw, multiplier = raw[:-len(suffix)], factor; break
    try:
        result = Decimal(raw) * multiplier
    except InvalidOperation:
        raise ValueError('Unsupported Kubernetes resource quantity') from None
    if not result.is_finite() or result < 0: raise ValueError('Nonnegative finite resource quantities required')
    return result


def pod_requests(spec):
    regular = {k: sum((quantity(c.get('resources', {}).get('requests', {}).get(k, 0), k == 'cpu')
                       for c in spec.get('containers', [])), Decimal(0)) for k in ('cpu', 'memory')}
    for c in spec.get('initContainers', []):
        if c.get('restartPolicy') == 'Always':
            raise ValueError('Native restartable init sidecars require a separately reviewed scheduling model')
        for k in regular:
            regular[k] = max(regular[k], quantity(c.get('resources', {}).get('requests', {}).get(k, 0), k == 'cpu'))
    return {k: v+quantity(spec.get('overhead', {}).get(k, 0), k == 'cpu') for k, v in regular.items()}


def tolerates(taint, tolerations):
    for t in tolerations:
        if t.get('effect') not in (None, '', taint.get('effect')): continue
        if t.get('operator') == 'Exists' and t.get('key', '') in ('', taint['key']): return True
        if t.get('operator', 'Equal') == 'Equal' and t.get('key') == taint['key'] and t.get('value', '') == taint.get('value', ''): return True
    return False


def database_job_resources():
    """Initial bounded scheduling budget, not measured performance acceptance."""
    return {'requests': {'cpu': '500m', 'memory': '512Mi'},
            'limits': {'cpu': '1', 'memory': '1Gi'}}


def database_requirements(lock_sha256):
    from reference_postgres import postgres_reader_resources
    return {'schema_version': 1, 'lock_sha256': lock_sha256,
            'includes_istio_sidecars': True, 'placement_reviewed': True,
            'pods': [{'requests': database_job_resources()['requests']},
                     {'requests': postgres_reader_resources()['requests'],
                      'tolerations': [{'operator': 'Exists'}]}]}


def admit(nodes, pods, requirements, lock_sha256, *, replace_esignet=True):
    if (requirements.get('schema_version') != 1 or requirements.get('lock_sha256') != lock_sha256 or
            requirements.get('includes_istio_sidecars') is not True or requirements.get('placement_reviewed') is not True or
            not isinstance(requirements.get('pods'), list) or not requirements['pods']):
        raise ValueError('Source-bound pod budgets including Istio and reviewed placement are required')
    available, metadata = {}, {}
    for node in nodes['items']:
        if node.get('spec', {}).get('unschedulable'): continue
        name = node['metadata']['name']; metadata[name] = node
        available[name] = {k: quantity(node['status']['allocatable'][k], k == 'cpu') for k in ('cpu', 'memory')}
        available[name]['pods'] = int(node['status']['allocatable']['pods'])
    for pod in pods['items']:
        if pod.get('status', {}).get('phase') in ('Succeeded', 'Failed'): continue
        node = pod.get('spec', {}).get('nodeName')
        if not node: raise ValueError('An existing unscheduled pod prevents a reliable capacity admission')
        if node not in available: continue
        # Existing eSignet pods already have capacity; replace their budget with
        # the complete desired set below rather than counting it twice.
        if replace_esignet and pod.get('metadata', {}).get('namespace') == 'esignet': continue
        for k, value in pod_requests(pod['spec']).items(): available[node][k] -= value
        available[node]['pods'] -= 1
    incoming = sorted(requirements['pods'], key=lambda p: quantity(p['requests']['memory']), reverse=True)
    for pod in incoming:
        request = {k: quantity(pod['requests'][k], k == 'cpu') for k in ('cpu', 'memory')}
        if any(v <= 0 for v in request.values()): raise ValueError('Explicit positive incoming CPU and memory budgets required')
        candidates = []
        for name, capacity in available.items():
            node = metadata[name]; selector = pod.get('node_selector', {})
            if any(node['metadata'].get('labels', {}).get(k) != v for k, v in selector.items()): continue
            if any(t.get('effect') in ('NoSchedule', 'NoExecute') and not tolerates(t, pod.get('tolerations', [])) for t in node.get('spec', {}).get('taints', [])): continue
            if capacity['pods'] > 0 and all(capacity[k] >= v for k, v in request.items()): candidates.append(name)
        if not candidates: raise ValueError('eSignet request/placement budget does not fit existing nodes; no compute will be added')
        selected = min(candidates, key=lambda name: available[name]['memory'])
        for k, value in request.items(): available[selected][k] -= value
        available[selected]['pods'] -= 1
    return {'request_fit': True, 'additional_vms': 0, 'performance_accepted': False}

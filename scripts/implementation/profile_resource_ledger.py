#!/usr/bin/env python3
"""Resource ledger for a selection profile: requests, limits, usage and fit per size tier.

Inputs are local files only:
  --renders       directories of <layer>-<release>.locked.yaml renders (first match wins);
                  render the profile at its "full" size so these hold chart requests
  --live-pods     a `kubectl get pods -A -o json` capture from the reference cluster,
                  used for sidecar, Istio and Kubernetes system requests on one node
  --usage         `kubectl top pods -A --containers` captures from the reference cluster
  --quota-review  optional recorded quota review (applied vCPU quota and the reference's projected vCPU)

Per selected workload it reports replicas, container requests and limits, JVM
heap flags, sidecar (from namespace injection labels and pod annotations),
persistent volumes, Jobs, and the highest measured CPU and memory. For each size
tier in terraform/profiles/<profile>/sizes.json it then applies that tier's
request, platform and JVM policy, sums the one-node footprint, checks it against
the tier's node shape and the recorded vCPU quota, and emits the tier's workload
values. Nothing here applies a setting.
"""
import argparse
import json
import math
import re
from pathlib import Path

from profile_closure import pod_specs, ruby_documents
from profile_selection import KIT, enabled_groups, kept, load, selection_profiles, with_groups
from profile_sizes import heap_for, load_sizes, mib, total_vcpu

# Measured on the reference nodes: allocatable memory is capacity minus about 500 MiB; CPU is not reserved.
MEMORY_RESERVE_MIB = 512
HEAP = re.compile(r'-Xm[sx][0-9]+[kKmMgG]?|-XX:(?:Max|Initial)RAMPercentage=[0-9.]+')


def cpu_m(value):
    if value in (None, ''):
        return 0
    value = str(value)
    return float(value[:-1]) if value.endswith('m') else float(value) * 1000


def mem_mi(value):
    if value in (None, ''):
        return 0
    value = str(value)
    for suffix, factor in (('Ki', 1 / 1024), ('Mi', 1), ('Gi', 1024), ('Ti', 1024 * 1024), ('k', 1000 / 1048576),
                           ('M', 1e6 / 1048576), ('G', 1e9 / 1048576), ('m', 1e-3 / 1048576)):
        if value.endswith(suffix):
            return float(value[:-len(suffix)]) * factor
    return float(value) / 1048576


def ceil_to(value, step):
    return int(math.ceil(value / step) * step)


def find_render(dirs, component):
    for folder in dirs:
        for prefix in ('mosip-', 'external-', 'esignet-'):
            path = Path(folder) / (prefix + component + '.locked.yaml')
            if path.exists():
                return path
    return None


def injected(selection, namespace):
    row = selection['namespaces'].get(namespace) or selection['external_namespaces'].get(namespace) or {}
    return bool(row.get('istio_injection'))


def pod_sidecar(doc, spec_parent, namespace, selection):
    labels = {**((spec_parent.get('metadata') or {}).get('labels') or {}), **((spec_parent.get('metadata') or {}).get('annotations') or {})}
    labels.update(((doc.get('metadata') or {}).get('annotations') or {}))
    if str(labels.get('sidecar.istio.io/inject', '')).lower() == 'false':
        return False
    return injected(selection, namespace)


def replicas_for(component, workload, spec, selection):
    count = spec.get('replicas')
    count = 1 if count is None else int(count)
    values = selection['external_values'].get(component, {})
    if component == 'kafka':
        if workload.endswith('zookeeper'):
            return int(values.get('zookeeper.replicaCount', count))
        return int(values.get('replicaCount', count))
    return count


def workloads(selection, component, dirs):
    path = find_render(dirs, component['name'])
    if path is None:
        return None, []
    rows = []
    disabled = {'partner-onboarder-' + m for m, on in selection['onboarder_modules'].items() if not on}
    enabled = sorted('partner-onboarder-' + m for m, on in selection['onboarder_modules'].items() if on)
    docs = [d for d in ruby_documents(path) if isinstance(d, dict)]
    if component['name'] == 'partner-onboarder' and enabled and not any((d.get('metadata') or {}).get('name') in enabled for d in docs):
        template = next((d for d in docs if d.get('kind') == 'Job'), None)
        if template is not None:
            docs.append(dict(template, metadata=dict(template['metadata'], name=enabled[0])))
    for doc in docs:
        meta = doc.get('metadata') or {}
        if meta.get('name') in disabled or (meta.get('annotations') or {}).get('helm.sh/hook') == 'test':
            continue
        kind = doc.get('kind')
        if kind == 'PersistentVolumeClaim':
            rows.append({'kind': kind, 'name': meta.get('name'), 'storage': (((doc.get('spec') or {}).get('resources') or {}).get('requests') or {}).get('storage')})
            continue
        for spec in pod_specs(doc):
            parent = ((doc.get('spec') or {}).get('template')) or {}
            containers = []
            for c in spec.get('containers') or []:
                res = c.get('resources') or {}
                env = ' '.join(str(e.get('value') or '') for e in (c.get('env') or []))
                containers.append({'name': c.get('name'), 'requests': res.get('requests') or {}, 'limits': res.get('limits') or {},
                                   'jvm_heap': sorted(set(HEAP.findall(env)))})
            vct = [{'name': (v.get('metadata') or {}).get('name'), 'storage': (((v.get('spec') or {}).get('resources') or {}).get('requests') or {}).get('storage')}
                   for v in ((doc.get('spec') or {}).get('volumeClaimTemplates') or [])]
            rows.append({'kind': kind, 'name': meta.get('name'),
                         'replicas': 1 if kind in ('Job', 'Pod') else replicas_for(component['name'], meta.get('name', ''), doc.get('spec') or {}, selection),
                         'containers': containers, 'sidecar': pod_sidecar(doc, parent, component['namespace'], selection),
                         'volume_claim_templates': vct})
    return path, rows


def workload_name(pod):
    name = re.sub(r'-[a-z0-9]{8,10}-[a-z0-9]{5}$', '', pod)
    return re.sub(r'-[0-9]+$', '', name) if name == pod else name


def parse_usage(paths):
    """(namespace, workload, container) -> {'cpu_m': max, 'memory_mi': max, 'samples': n, 'pods': set}."""
    table = {}
    for path in paths:
        for line in Path(path).read_text().splitlines()[1:]:
            parts = line.split()
            if len(parts) != 5:
                continue
            namespace, pod, container, cpu, memory = parts
            row = table.setdefault((namespace, workload_name(pod), container), {'cpu_m': 0, 'memory_mi': 0, 'samples': 0, 'pods': set()})
            row['cpu_m'] = max(row['cpu_m'], cpu_m(cpu))
            row['memory_mi'] = max(row['memory_mi'], mem_mi(memory))
            row['samples'] += 1
            row['pods'].add(pod)
    return table


def platform(live_pods, usage):
    """Requests of what one Kubernetes node runs besides the selection: RKE2 static pods, one pod of
    each system DaemonSet, system singletons and Istio. Monitoring, logging and Rancher are left out (D5)."""
    pods = json.loads(Path(live_pods).read_text())['items']

    def requests(pod):
        cpu = sum(cpu_m(((c.get('resources') or {}).get('requests') or {}).get('cpu')) for c in pod['spec']['containers'])
        mem = sum(mem_mi(((c.get('resources') or {}).get('requests') or {}).get('memory')) for c in pod['spec']['containers'])
        return cpu, mem
    system = [p for p in pods if p['metadata']['namespace'] in ('kube-system', 'istio-system', 'istio-operator')
              and p['status'].get('phase') == 'Running']
    static = {}
    for p in system:
        owners = p['metadata'].get('ownerReferences') or []
        if owners and owners[0]['kind'] == 'Node':
            static.setdefault(owners[0]['name'], []).append(p)
    node = max(static, key=lambda n: len(static[n])) if static else None
    rows, seen = [], set()
    for p in system:
        owners = p['metadata'].get('ownerReferences') or []
        owner = owners[0] if owners else {'kind': 'None', 'name': p['metadata']['name']}
        if owner['kind'] == 'Node':
            if owner['name'] != node:
                continue
            group = 'static control plane (one server node)'
            name = re.sub('-' + re.escape(node) + '$', '', p['metadata']['name'])
        elif owner['kind'] == 'DaemonSet':
            if owner['name'] in seen:
                continue
            seen.add(owner['name'])
            group, name = 'daemonset (one per node)', owner['name']
        elif owner['kind'] == 'ReplicaSet':
            group, name = 'singleton', re.sub(r'-[a-z0-9]{8,10}$', '', owner['name'])
        else:
            continue
        cpu, mem = requests(p)
        measured = [(row['cpu_m'], row['memory_mi']) for (ns, wl, ct), row in usage.items()
                    if ns == p['metadata']['namespace'] and p['metadata']['name'] in row['pods']]
        rows.append({'namespace': p['metadata']['namespace'], 'name': name, 'group': group, 'request_cpu_m': cpu, 'request_memory_mi': mem,
                     'measured_cpu_m': sum(m[0] for m in measured) if measured else None,
                     'measured_memory_mi': sum(m[1] for m in measured) if measured else None})
    sidecars = [((c.get('resources') or {}).get('requests') or {}, (c.get('resources') or {}).get('limits') or {})
                for p in pods for c in p['spec']['containers'] if c['name'] == 'istio-proxy' and p['metadata']['namespace'] != 'istio-system']
    sidecar = {'request_cpu_m': cpu_m(sidecars[0][0].get('cpu')) if sidecars else 100, 'request_memory_mi': mem_mi(sidecars[0][0].get('memory')) if sidecars else 128,
               'limit_cpu_m': cpu_m(sidecars[0][1].get('cpu')) if sidecars else 2000, 'limit_memory_mi': mem_mi(sidecars[0][1].get('memory')) if sidecars else 1024,
               'observed_sidecars': len(sidecars), 'uniform': len({json.dumps(s, sort_keys=True) for s in sidecars}) == 1}
    cpu_values = sorted(row['cpu_m'] for (ns, wl, ct), row in usage.items() if ct == 'istio-proxy' and ns != 'istio-system')
    mem_values = sorted(row['memory_mi'] for (ns, wl, ct), row in usage.items() if ct == 'istio-proxy' and ns != 'istio-system')
    sidecar['measured_cpu_m_median'] = cpu_values[len(cpu_values) // 2] if cpu_values else 0
    sidecar['measured_memory_mi_median'] = mem_values[len(mem_values) // 2] if mem_values else 0
    return {'node_sampled': node, 'rows': rows, 'sidecar': sidecar}


def measured_for(usage, namespace, workload, container, component):
    row = usage.get((namespace, workload, container))
    if row is None:
        return None
    note = {}
    if component == 'kafka' and len(row['pods']) > 1:
        # The reference ran five replicas with replication factor 3; one replica keeps the busiest
        # replica's partitions but drops replication traffic. Use the busiest replica, not the sum.
        note = {'note': 'busiest of %d reference replicas' % len(row['pods'])}
    return dict({'cpu_m': row['cpu_m'], 'memory_mi': row['memory_mi'], 'samples': row['samples']}, **note)


def live_requests(live_pods):
    """(namespace, workload, container) -> requests and limits seen on the live reference cluster."""
    table = {}
    for pod in json.loads(Path(live_pods).read_text())['items']:
        for c in pod['spec']['containers']:
            res = c.get('resources') or {}
            table[(pod['metadata']['namespace'], workload_name(pod['metadata']['name']), c['name'])] = {
                'request_cpu_m': cpu_m((res.get('requests') or {}).get('cpu')), 'request_memory_mi': mem_mi((res.get('requests') or {}).get('memory')),
                'limit_cpu_m': cpu_m((res.get('limits') or {}).get('cpu')), 'limit_memory_mi': mem_mi((res.get('limits') or {}).get('memory'))}
    return table


def propose(policy, rendered_cpu, rendered_mem, limit_mem, measured, heap=None, nonheap_mi=0):
    """Requests for one container under a size policy.
    chart: the rendered request. measured: CPU from the measured peak, never above the rendered request;
    memory from the working set (or, under a heap cap, the smaller of the working set and cap plus
    non-heap), never below that estimate and within the limit."""
    if policy['mode'] == 'chart':
        return rendered_cpu, rendered_mem, 'chart'
    if measured is None:
        return rendered_cpu, rendered_mem, 'kept: not measured'
    cpu = max(ceil_to(measured['cpu_m'] * policy['cpu_factor'], policy['cpu_step_m']), policy['cpu_floor_m'])
    cpu = min(cpu, rendered_cpu) if rendered_cpu else cpu
    working = measured['memory_mi']
    basis = 'measured'
    if heap is not None:
        working = min(working, mib(heap['xmx']) + nonheap_mi)
        basis = 'measured, heap cap estimate'
    mem = max(ceil_to(working * policy['memory_factor'], policy['memory_step_mi']), policy['memory_floor_mi'])
    mem = max(min(mem, limit_mem), ceil_to(working, policy['memory_step_mi'])) if limit_mem else mem
    return cpu, mem, basis


def override_prefix(component, workload):
    if workload.endswith('zookeeper'):
        return 'zookeeper.resources'
    if component == 'keycloak' and workload == 'keycloak-postgresql':
        return 'postgresql.primary.resources'
    return 'resources'


def size_view(name, size, components, plat, sidecar_count, largest_job, quota):
    req, plat_policy = size['requests'], size['platform']
    side = plat['sidecar']
    side_cpu = side['request_cpu_m'] if plat_policy['mode'] == 'chart' else plat_policy['sidecar']['cpu_m']
    side_mem = side['request_memory_mi'] if plat_policy['mode'] == 'chart' else plat_policy['sidecar']['memory_mi']
    plat_cpu = sum(r['request_cpu_m'] for r in plat['rows'])
    plat_mem = sum(r['request_memory_mi'] for r in plat['rows'])
    if plat_policy['mode'] == 'measured':
        for r in plat['rows']:
            if r['name'].startswith('istiod'):
                plat_cpu -= max(r['request_cpu_m'] - plat_policy['istiod']['cpu_m'], 0)
                plat_mem -= max(r['request_memory_mi'] - plat_policy['istiod']['memory_mi'], 0)
    cpu = mem = 0
    values, rows = {}, []
    for e in components:
        if e['host'] != 'node':
            continue
        for w in e['workloads']:
            if w['kind'] in ('Job', 'Pod'):
                continue
            heap = heap_for(size, e['component']) if (e['layer'] == 'mosip' and w['jvm_heap']) else None
            pc, pm, basis = propose(req, w['request_cpu_m'], w['request_memory_mi'], w['limit_memory_mi'], w['measured'], heap,
                                    size['jvm'].get('nonheap_mi', 0))
            cpu += w['replicas'] * pc
            mem += w['replicas'] * pm
            rows.append({'component': e['component'], 'workload': w['workload'], 'container': w['container'], 'request_cpu_m': pc,
                         'request_memory_mi': pm, 'basis': basis, 'heap': heap})
            if req['mode'] == 'measured' and basis != 'kept: not measured' and (pc, pm) != (w['request_cpu_m'], w['request_memory_mi']):
                prefix = override_prefix(e['component'], w['workload'])
                values.setdefault(e['component'], {})[prefix + '.requests.cpu'] = '%dm' % pc
                values.setdefault(e['component'], {})[prefix + '.requests.memory'] = '%dMi' % pm
    need = {'cpu_m': cpu + sidecar_count * side_cpu + plat_cpu + largest_job['request_cpu_m'],
            'memory_mi': mem + sidecar_count * side_mem + plat_mem + largest_job['request_memory_mi']}
    alloc_cpu = size['node']['vcpu'] * 1000
    alloc_mem = size['node']['memory_gib'] * 1024 - MEMORY_RESERVE_MIB
    vcpu = total_vcpu(size)
    quota_row = None
    if quota:
        headroom = quota['applied_standard_on_demand_vcpu_quota'] - quota['projected_total_vcpus']
        quota_row = {'quota_vcpu': quota['applied_standard_on_demand_vcpu_quota'], 'reference_projected_vcpu': quota['projected_total_vcpus'],
                     'headroom_vcpu': headroom, 'fits_alongside_reference': vcpu <= headroom, 'recorded_at': quota.get('reviewed_at_utc')}
    return {'intent': size['intent'], 'status': size['status'], 'node': size['node'], 'support_host': size['support_host'],
            'total_vcpu': vcpu, 'policies': {k: size[k]['mode'] for k in ('requests', 'platform', 'jvm')},
            'node_requests': {'cpu_m': need['cpu_m'], 'memory_mi': round(need['memory_mi'])},
            'fit': {'cpu_headroom_m': alloc_cpu - need['cpu_m'], 'memory_headroom_mi': round(alloc_mem - need['memory_mi']),
                    'fits': need['cpu_m'] <= alloc_cpu and need['memory_mi'] <= alloc_mem},
            'quota': quota_row, 'workload_values': values, 'rows': rows}


def ledger(selection, dirs, live_pods, usage_paths, sizes, quota=None):
    usage = parse_usage(usage_paths)
    plat = platform(live_pods, usage)
    live = live_requests(live_pods)
    components, missing = [], []
    for c in kept(selection):
        if c['kind'] in ('objects', 'routing', 'retained_secret'):
            continue
        if c['kind'] == 'host_service':
            components.append({'component': c['name'], 'layer': c['layer'], 'host': 'support', 'kind': 'host_service', 'workloads': [], 'pvcs': [],
                               'note': 'runs on the support host with NFS and NGINX; not measured in the reference'})
            continue
        path, rows = workloads(selection, c, dirs)
        if path is None:
            missing.append(c['name'])
            continue
        entry = {'component': c['name'], 'layer': c['layer'], 'namespace': c['namespace'], 'host': 'node', 'kind': c['kind'],
                 'render': str(path.parent.name) + '/' + path.name, 'workloads': [], 'pvcs': []}
        for row in rows:
            if row['kind'] == 'PersistentVolumeClaim':
                entry['pvcs'].append({'name': row['name'], 'storage': row['storage']})
                continue
            entry['pvcs'] += [dict(v, workload=row['name'], per_replica=True) for v in row['volume_claim_templates']]
            for container in row['containers']:
                rc, rm = cpu_m(container['requests'].get('cpu')), mem_mi(container['requests'].get('memory'))
                lc, lm = cpu_m(container['limits'].get('cpu')), mem_mi(container['limits'].get('memory'))
                first = container is row['containers'][0]
                proxy = usage.get((c['namespace'], row['name'], 'istio-proxy')) if row['sidecar'] and first else None
                seen = live.get((c['namespace'], row['name'], container['name']))
                differs = bool(seen) and (round(seen['request_cpu_m']) != round(rc) or round(seen['request_memory_mi']) != round(rm))
                entry['workloads'].append({'workload': row['name'], 'kind': row['kind'], 'replicas': row['replicas'], 'container': container['name'],
                                           'request_cpu_m': rc, 'request_memory_mi': rm, 'limit_cpu_m': lc, 'limit_memory_mi': lm,
                                           'jvm_heap': container['jvm_heap'], 'sidecar': row['sidecar'] and first,
                                           'measured': measured_for(usage, c['namespace'], row['name'], container['name'], c['name']),
                                           'sidecar_measured': {'cpu_m': proxy['cpu_m'], 'memory_mi': proxy['memory_mi']} if proxy else None,
                                           'live_request': seen, 'differs_from_live': differs})
        components.append(entry)
    steady = [(e, w) for e in components if e['host'] == 'node' for w in e['workloads'] if w['kind'] not in ('Job', 'Pod')]
    sidecar_count = sum(w['replicas'] for e, w in steady if w['sidecar'])
    side = plat['sidecar']
    jobs = [{'component': e['component'], 'workload': w['workload'], 'request_cpu_m': w['request_cpu_m'], 'request_memory_mi': w['request_memory_mi'],
             'limit_cpu_m': w['limit_cpu_m'], 'limit_memory_mi': w['limit_memory_mi']}
            for e in components for w in e['workloads'] if w['kind'] in ('Job', 'Pod')]
    largest_job = max(jobs, key=lambda j: (j['request_cpu_m'], j['request_memory_mi']), default={'workload': 'none', 'request_cpu_m': 0, 'request_memory_mi': 0})
    measured = {'applications_cpu_m': sum(w['replicas'] * (w['measured'] or {}).get('cpu_m', 0) for e, w in steady),
                'applications_memory_mi': sum(w['replicas'] * (w['measured'] or {}).get('memory_mi', 0) for e, w in steady),
                'sidecars_cpu_m': sum(w['replicas'] * (w['sidecar_measured'] or {}).get('cpu_m', side['measured_cpu_m_median']) for e, w in steady if w['sidecar']),
                'sidecars_memory_mi': sum(w['replicas'] * (w['sidecar_measured'] or {}).get('memory_mi', side['measured_memory_mi_median']) for e, w in steady if w['sidecar']),
                'platform_cpu_m': sum(r['measured_cpu_m'] or 0 for r in plat['rows']),
                'platform_memory_mi': sum(r['measured_memory_mi'] or 0 for r in plat['rows'])}
    measured['cpu_m'] = measured['applications_cpu_m'] + measured['sidecars_cpu_m'] + measured['platform_cpu_m']
    measured['memory_mi'] = measured['applications_memory_mi'] + measured['sidecars_memory_mi'] + measured['platform_memory_mi']
    measured['unmeasured_components'] = sorted({e['component'] for e, w in steady if w['measured'] is None})
    rendered = {'cpu_m': sum(w['replicas'] * w['request_cpu_m'] for e, w in steady) + sidecar_count * side['request_cpu_m'] + sum(r['request_cpu_m'] for r in plat['rows']),
                'memory_mi': sum(w['replicas'] * w['request_memory_mi'] for e, w in steady) + sidecar_count * side['request_memory_mi'] + sum(r['request_memory_mi'] for r in plat['rows']),
                'limit_cpu_m': sum(w['replicas'] * w['limit_cpu_m'] for e, w in steady) + sidecar_count * side['limit_cpu_m'],
                'limit_memory_mi': sum(w['replicas'] * w['limit_memory_mi'] for e, w in steady) + sidecar_count * side['limit_memory_mi']}
    return {
        'profile': selection['profile'],
        'inputs': {'renders': [str(d) for d in dirs], 'live_pods': str(live_pods), 'usage': [str(p) for p in usage_paths]},
        'allocatable': 'CPU equals vCPU (no reservation on the reference nodes); memory is capacity minus %d MiB' % MEMORY_RESERVE_MIB,
        'components': components,
        'missing_renders': missing,
        'platform': plat,
        'sidecar_count': sidecar_count,
        'render_differs_from_live': sorted({'%s/%s' % (e['component'], w['workload']) for e in components for w in e['workloads'] if w['differs_from_live']}),
        'jobs': jobs,
        'largest_job': largest_job,
        'rendered': rendered,
        'measured': measured,
        'default_size': sizes['default_size'],
        'sizes': {name: size_view(name, size, components, plat, sidecar_count, largest_job, quota) for name, size in sizes['sizes'].items()},
    }


def verify_override_paths(sizes_view, cache):
    """Check that each size's override keys exist in the locked chart's values.yaml (or a bundled subchart)."""
    import io
    import tarfile
    from collect_upstream_charts import yaml
    lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
    keys_by_release = {}
    for view in sizes_view.values():
        for release, keys in view['workload_values'].items():
            keys_by_release.setdefault(release, set()).update(keys)
    result = {}
    for release, keys in sorted(keys_by_release.items()):
        rows = [r for r in lock['charts'] if any(u['release'] == release and u['layer'] in ('mosip', 'external') for u in r['uses'])]
        if len(rows) != 1:
            result[release] = 'chart not found'
            continue
        with tarfile.open(Path(cache) / rows[0]['cache_filename']) as archive:
            member = next(m for m in archive.getmembers() if m.name.count('/') == 1 and m.name.endswith('/values.yaml'))
            values = yaml(archive.extractfile(member).read()) or {}
            subcharts = {}
            for m in archive.getmembers():
                parts = m.name.split('/')
                if len(parts) == 4 and parts[1] == 'charts' and parts[3] == 'values.yaml' and m.isfile():
                    subcharts[parts[2]] = yaml(archive.extractfile(m).read()) or {}
                if len(parts) == 3 and parts[1] == 'charts' and parts[2].endswith('.tgz'):
                    with tarfile.open(fileobj=io.BytesIO(archive.extractfile(m).read()), mode='r:gz') as child:
                        inner = next(c for c in child.getmembers() if c.name.count('/') == 1 and c.name.endswith('/values.yaml'))
                        subcharts[inner.name.split('/')[0]] = yaml(child.extractfile(inner).read()) or {}
        missing = []
        for key in sorted(keys):
            parents = key.split('.')[:-2]
            node = values
            for part in parents:
                node = node.get(part) if isinstance(node, dict) else None
            if not isinstance(node, dict) and parents and parents[0] in subcharts:
                node = subcharts[parents[0]]
                for part in parents[1:]:
                    node = node.get(part) if isinstance(node, dict) else None
            if not isinstance(node, dict):
                missing.append(key)
        result[release] = 'verified' if not missing else 'missing: ' + ', '.join(missing)
    return result


def heap_mib(flag):
    match = re.fullmatch(r'-Xm[sx]([0-9]+)([kKmMgG]?)', flag)
    if not match:
        return None
    return int(match[1]) * {'': 1 / 1048576, 'k': 1 / 1024, 'K': 1 / 1024, 'm': 1, 'M': 1, 'g': 1024, 'G': 1024}[match[2]]


def gib(mi):
    return '%.1f' % (mi / 1024)


def cores(m):
    return '%.2f' % (m / 1000)


def findings(result):
    rendered, measured = result['rendered'], result['measured']
    sizes = result['sizes']
    side = result['platform']['sidecar']
    job = result['largest_job']
    steady = [(e, w) for e in result['components'] for w in e['workloads'] if w['kind'] not in ('Job', 'Pod')]
    jvms = [w for e, w in steady if w['jvm_heap']]
    xms = sum(heap_mib(f) for w in jvms for f in w['jvm_heap'] if f.startswith('-Xms'))
    busiest = max(((e['component'], w['sidecar_measured']) for e, w in steady if w['sidecar'] and w['sidecar_measured']),
                  key=lambda r: r[1]['cpu_m'], default=('none', {'cpu_m': 0}))
    lines = [
        'Rendered requests are %s cores and %s GiB on one node, plus the largest Job (%s, %s cores).' % (
            cores(rendered['cpu_m']), gib(rendered['memory_mi']), job['workload'], cores(job['request_cpu_m'])),
        'Measured steady use is %s cores (applications %s, sidecars %s, platform %s) and %s GiB. %d JVM services start with -Xms totalling %s GiB; memory, not CPU, is the constraint.' % (
            cores(measured['cpu_m']), cores(measured['applications_cpu_m']), cores(measured['sidecars_cpu_m']), cores(measured['platform_cpu_m']),
            gib(measured['memory_mi']), len(jvms), gib(xms)),
        '%d sidecars request %dm and %dMi each under chart settings (%s cores); the measured median is %dm and the busiest selected sidecar is %s at %dm.' % (
            result['sidecar_count'], side['request_cpu_m'], side['request_memory_mi'], cores(result['sidecar_count'] * side['request_cpu_m']),
            side['measured_cpu_m_median'], busiest[0], busiest[1]['cpu_m']),
    ]
    for name in sorted(sizes, key=lambda n: sizes[n]['total_vcpu']):
        v = sizes[name]
        quota = v['quota']
        quota_text = '' if not quota else ' Alongside the reference estate it %s the recorded quota (%d of %d vCPU free).' % (
            'fits' if quota['fits_alongside_reference'] else 'exceeds', quota['headroom_vcpu'], quota['quota_vcpu'])
        short = ''
        if not v['fit']['fits']:
            top = sorted(v['rows'], key=lambda r: -r['request_memory_mi'])[:5]
            short = ' Largest memory requests: %s.' % ', '.join('%s %s GiB' % (r['component'], gib(r['request_memory_mi'])) for r in top)
        lines.append('Size %s (%s, %d vCPU in total): requests %s cores and %s GiB on a %d vCPU, %d GiB node; %s (CPU %s cores spare, memory %s GiB spare).%s%s' % (
            name, v['node']['instance_type'], v['total_vcpu'], cores(v['node_requests']['cpu_m']), gib(v['node_requests']['memory_mi']),
            v['node']['vcpu'], v['node']['memory_gib'], 'fits' if v['fit']['fits'] else 'does not fit',
            cores(v['fit']['cpu_headroom_m']), gib(v['fit']['memory_headroom_mi']), quota_text, short))
    lines += [
        'The default size is %s. Sidecar and istiod requests in the measured sizes need IstioOperator values in a profile platform module; JVM heap caps are applied by the profile compiler through additionalResources.javaOpts.' % result['default_size'],
        'Not measured: %s (rendered requests used), the support host, and cold-start peaks (the snapshots are steady states after deploy or resume; rendered limits sum to %s cores, so a full resume is CPU bound).' % (
            ', '.join(measured['unmeasured_components']) or 'none', cores(rendered['limit_cpu_m'])),
    ]
    return lines


def markdown(result):
    sizes = result['sizes']
    order = sorted(sizes, key=lambda n: sizes[n]['total_vcpu'])
    out = ['# %s resource ledger' % result['profile'].capitalize(), '',
           'Generated by `scripts/implementation/profile_resource_ledger.py`. Inputs: renders %s; live pods %s; %d usage snapshots.' % (
               ', '.join(Path(d).name for d in result['inputs']['renders']), Path(result['inputs']['live_pods']).parent.parent.name, len(result['inputs']['usage'])), '',
           'Requests decide scheduling on one node; measured values are the highest steady value seen in the reference snapshots, not cold start peaks. ' + result['allocatable'] + '.', '',
           '## Findings', ''] + ['%d. %s' % (n, line) for n, line in enumerate(findings(result), 1)] + [
           '', '## Size tiers', '',
           '| Size | Node | Support host | Total vCPU | Policies (requests, platform, JVM) | Node requests: CPU / GiB | Headroom: CPU / GiB | Fits node | Fits quota with reference | Status |',
           '| --- | --- | --- | ---: | --- | --- | --- | --- | --- | --- |']
    for name in order:
        v = sizes[name]
        q = v['quota']
        out.append('| %s | %s (%d vCPU, %d GiB) | %s (%d vCPU, %d GiB) | %d | %s | %s / %s | %s / %s | %s | %s | %s |' % (
            name, v['node']['instance_type'], v['node']['vcpu'], v['node']['memory_gib'], v['support_host']['instance_type'], v['support_host']['vcpu'],
            v['support_host']['memory_gib'], v['total_vcpu'], ', '.join(v['policies'][k] for k in ('requests', 'platform', 'jvm')),
            cores(v['node_requests']['cpu_m']), gib(v['node_requests']['memory_mi']), cores(v['fit']['cpu_headroom_m']), gib(v['fit']['memory_headroom_mi']),
            'yes' if v['fit']['fits'] else 'no', '-' if not q else ('yes' if q['fits_alongside_reference'] else 'no'), v['status']))
    quota = next((sizes[n]['quota'] for n in order if sizes[n]['quota']), None)
    if quota:
        out += ['', 'Quota: %d vCPU Standard On-Demand quota and %d vCPU projected for the reference estate, recorded %s (local evidence, not a live AWS read).' % (
            quota['quota_vcpu'], quota['reference_projected_vcpu'], quota['recorded_at'])]
    out += ['', '## Node totals', '', '| View | CPU (cores) | Memory (GiB) |', '| --- | ---: | ---: |',
            '| Rendered requests (chart) | %s | %s |' % (cores(result['rendered']['cpu_m']), gib(result['rendered']['memory_mi'])),
            '| Rendered limits | %s | %s |' % (cores(result['rendered']['limit_cpu_m']), gib(result['rendered']['limit_memory_mi'])),
            '| Measured peak sum | %s | %s |' % (cores(result['measured']['cpu_m']), gib(result['measured']['memory_mi']))]
    for name in order:
        out.append('| Size %s requests (with the largest Job) | %s | %s |' % (name, cores(sizes[name]['node_requests']['cpu_m']), gib(sizes[name]['node_requests']['memory_mi'])))
    measured_sizes = [n for n in order if sizes[n]['policies']['requests'] == 'measured']
    out += ['', '## Per workload', '',
            'Live: whether the chart request equals the request on the live reference pod (25 October capture); "-" means not running there. Size columns are requests in m / Mi.', '',
            '| Component | Workload | Container | Replicas | Req CPU m | Req Mi | Lim CPU m | Lim Mi | Live | JVM heap | Sidecar | Peak CPU m | Peak Mi | ' +
            ' | '.join('Size %s' % n for n in measured_sizes) + ' |',
            '| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | ---: | ---: | ' + ' | '.join('---:' for _ in measured_sizes) + ' |']
    proposals = {n: {(r['component'], r['workload'], r['container']): r for r in sizes[n]['rows']} for n in measured_sizes}
    for e in result['components']:
        if not e['workloads']:
            out.append('| %s | (support host) |' % e['component'] + ' |' * (12 + len(measured_sizes)))
        for w in e['workloads']:
            m = w['measured'] or {}
            live = '-' if not w['live_request'] else ('differs' if w['differs_from_live'] else 'same')
            cells = []
            for n in measured_sizes:
                row = proposals[n].get((e['component'], w['workload'], w['container']))
                cells.append('-' if row is None else '%d / %d' % (row['request_cpu_m'], row['request_memory_mi']))
            out.append('| %s | %s | %s | %s | %d | %d | %d | %d | %s | %s | %s | %s | %s | %s |' % (
                e['component'], w['workload'] + (' (Job)' if w['kind'] == 'Job' else ''), w['container'], w['replicas'], w['request_cpu_m'], w['request_memory_mi'],
                w['limit_cpu_m'], w['limit_memory_mi'], live, ' '.join(w['jvm_heap']) or '-', 'yes' if w['sidecar'] else 'no',
                '%d' % m['cpu_m'] if m else '-', '%d' % m['memory_mi'] if m else '-', ' | '.join(cells)))
    out += ['', '## Persistent volumes', '', '| Component | Claim | Size | Per replica |', '| --- | --- | --- | --- |']
    for e in result['components']:
        for v in e.get('pvcs', []):
            out.append('| %s | %s | %s | %s |' % (e['component'], v.get('workload', '') + ('/' if v.get('workload') else '') + str(v['name']), v['storage'], 'yes' if v.get('per_replica') else 'no'))
    out += ['', '## Platform on one node (from live reference requests)', '', '| Namespace | Name | Group | Req CPU m | Req Mi | Measured CPU m | Measured Mi |', '| --- | --- | --- | ---: | ---: | ---: | ---: |']
    for r in sorted(result['platform']['rows'], key=lambda r: (r['group'], r['name'])):
        out.append('| %s | %s | %s | %d | %d | %s | %s |' % (r['namespace'], r['name'], r['group'], r['request_cpu_m'], r['request_memory_mi'],
                                                            '-' if r['measured_cpu_m'] is None else '%d' % r['measured_cpu_m'],
                                                            '-' if r['measured_memory_mi'] is None else '%d' % r['measured_memory_mi']))
    out += ['', '## Size workload values', '', 'Resolved into `terraform/profiles/%s/sizes.resolved.json` by `profile_sizes.py --write`. Keys use the existing `workload_values` format.' % result['profile'], '',
            '| Release | Sizes with overrides | Chart path check |', '| --- | --- | --- |']
    for release, check in sorted(result.get('override_paths', {}).items()):
        out.append('| %s | %s | %s |' % (release, ', '.join(n for n in order if release in sizes[n]['workload_values']), check))
    if result['missing_renders']:
        out += ['', 'Missing renders: ' + ', '.join(result['missing_renders'])]
    return '\n'.join(out) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', required=True, choices=selection_profiles())
    parser.add_argument('--renders', type=Path, nargs='+', required=True)
    parser.add_argument('--live-pods', type=Path, required=True)
    parser.add_argument('--usage', type=Path, nargs='+', required=True)
    parser.add_argument('--quota-review', type=Path)
    parser.add_argument('--cache', type=Path, default=KIT / 'private/upstream-artifacts')
    parser.add_argument('--json', type=Path, required=True)
    parser.add_argument('--markdown', type=Path, required=True)
    parser.add_argument('--enable-group', action='append', default=[], help='switch on an optional group for this ledger only')
    parser.add_argument('--disable-group', action='append', default=[], help='switch off an optional group for this ledger only')
    args = parser.parse_args()
    quota = json.loads(args.quota_review.read_text()) if args.quota_review else None
    selection = with_groups(with_groups(load(args.profile), args.enable_group), args.disable_group, enabled=False)
    result = ledger(selection, args.renders, args.live_pods, args.usage, load_sizes(args.profile), quota)
    result['enabled_groups'] = sorted(enabled_groups(selection))
    result['override_paths'] = verify_override_paths(result['sizes'], args.cache)
    args.json.write_text(json.dumps(result, indent=1, default=sorted) + '\n')
    args.markdown.write_text(markdown(result))
    print(json.dumps({name: {'vcpu': v['total_vcpu'], 'requests': v['node_requests'], 'fits': v['fit']['fits'],
                             'quota': (v['quota'] or {}).get('fits_alongside_reference')} for name, v in result['sizes'].items()}, indent=1))


if __name__ == '__main__':
    main()

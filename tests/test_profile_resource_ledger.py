"""The resource ledger sums one-node requests correctly per size and its proposal rules are conservative."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from profile_resource_ledger import cpu_m, ledger, mem_mi, parse_usage, propose
from profile_selection import load
from profile_sizes import load_sizes

MEASURED = {'mode': 'measured', 'cpu_factor': 2.0, 'cpu_floor_m': 20, 'cpu_step_m': 10, 'memory_factor': 1.25,
            'memory_floor_mi': 128, 'memory_step_mi': 64}


def workload(kind, name, cpu, memory, replicas=1, inject=None, limit_memory=None, java=None):
    meta = {'annotations': {'sidecar.istio.io/inject': inject}} if inject else {}
    res = {'requests': {'cpu': cpu, 'memory': memory}}
    if limit_memory:
        res['limits'] = {'memory': limit_memory}
    container = {'name': name, 'resources': res}
    if java:
        container['env'] = [{'name': 'JDK_JAVA_OPTIONS', 'value': java}]
    spec = {'template': {'metadata': meta, 'spec': {'containers': [container]}}}
    if kind != 'Job':
        spec['replicas'] = replicas
    return {'apiVersion': 'v1', 'kind': kind, 'metadata': {'name': name}, 'spec': spec}


def pod(namespace, name, containers, owner=None):
    return {'metadata': {'namespace': namespace, 'name': name, 'ownerReferences': [owner] if owner else []},
            'status': {'phase': 'Running'},
            'spec': {'containers': [{'name': n, 'resources': {'requests': r, 'limits': {'cpu': '2', 'memory': '1Gi'}}} for n, r in containers]}}


class Units(unittest.TestCase):
    def test_quantities(self):
        self.assertEqual(cpu_m('250m'), 250)
        self.assertEqual(cpu_m('2'), 2000)
        self.assertEqual(mem_mi('1Gi'), 1024)
        self.assertAlmostEqual(mem_mi('32567480Ki'), 31804.18, places=1)
        self.assertEqual(mem_mi(None), 0)

    def test_proposal_lowers_cpu_only_and_never_puts_memory_below_working_set(self):
        cpu, mem, basis = propose(MEASURED, 1000, 4000, 8000, {'cpu_m': 200, 'memory_mi': 4400})
        self.assertEqual((cpu, basis), (400, 'measured'))
        self.assertGreaterEqual(mem, 4400)
        self.assertLessEqual(mem, 8000)
        self.assertEqual(propose(MEASURED, 100, 100, 0, {'cpu_m': 500, 'memory_mi': 10})[:2], (100, 128))
        self.assertEqual(propose(MEASURED, 300, 512, 1024, None), (300, 512, 'kept: not measured'))
        self.assertEqual(propose({'mode': 'chart'}, 300, 512, 1024, {'cpu_m': 1, 'memory_mi': 1}), (300, 512, 'chart'))

    def test_heap_cap_bounds_the_memory_estimate(self):
        cpu, mem, basis = propose(dict(MEASURED, memory_factor=1.0), 1000, 4000, 8000, {'cpu_m': 200, 'memory_mi': 4400},
                                  heap={'xms': '512m', 'xmx': '1536m'}, nonheap_mi=384)
        self.assertEqual(mem, 1920)
        self.assertEqual(basis, 'measured, heap cap estimate')


class Totals(unittest.TestCase):
    def test_each_size_sums_replicas_sidecars_platform_job_and_kafka_override(self):
        selection = copy.deepcopy(load('hackathon'))
        # Only three components, to keep the arithmetic visible.
        selection['components'] = [c for c in selection['components'] if c['name'] in ('keymanager', 'kafka', 'kernel-keygen')]
        sizes = load_sizes('hackathon')
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            renders = root / 'renders'; renders.mkdir()
            (renders / 'mosip-keymanager.locked.yaml').write_text(json.dumps(workload('Deployment', 'keymanager', '1000m', '4000Mi', limit_memory='8000Mi', java='-Xms4000m -Xmx5400m')) + '\n')
            (renders / 'mosip-kernel-keygen.locked.yaml').write_text(json.dumps(workload('Job', 'kernel-keygen', '500m', '512Mi', inject='false')) + '\n')
            kafka = [workload('StatefulSet', 'kafka', '500m', '2500Mi', replicas=5), workload('StatefulSet', 'kafka-zookeeper', '150m', '600Mi', replicas=5)]
            (renders / 'external-kafka.locked.yaml').write_text('\n---\n'.join(json.dumps(d) for d in kafka) + '\n')
            live = {'items': [
                pod('kube-system', 'etcd-n1', [('etcd', {'cpu': '200m', 'memory': '512Mi'})], {'kind': 'Node', 'name': 'n1'}),
                pod('kube-system', 'etcd-n2', [('etcd', {'cpu': '200m', 'memory': '512Mi'})], {'kind': 'Node', 'name': 'n2'}),
                pod('kube-system', 'canal-a', [('canal', {'cpu': '250m'})], {'kind': 'DaemonSet', 'name': 'canal'}),
                pod('kube-system', 'canal-b', [('canal', {'cpu': '250m'})], {'kind': 'DaemonSet', 'name': 'canal'}),
                pod('istio-system', 'istiod-abc12345-xyz12', [('discovery', {'cpu': '500m', 'memory': '2Gi'})], {'kind': 'ReplicaSet', 'name': 'istiod-abc12345'}),
                pod('keymanager', 'keymanager-abc12345-xyz12', [('keymanager', {'cpu': '1000m', 'memory': '4000Mi'}), ('istio-proxy', {'cpu': '100m', 'memory': '128Mi'})]),
            ]}
            (root / 'pods.json').write_text(json.dumps(live))
            (root / 'top.txt').write_text('NAMESPACE POD NAME CPU MEM\n'
                                          'keymanager keymanager-abc12345-xyz12 keymanager 200m 4400Mi\n'
                                          'keymanager keymanager-abc12345-xyz12 istio-proxy 6m 60Mi\n'
                                          'kafka kafka-0 kafka 300m 1500Mi\nkafka kafka-1 kafka 100m 1400Mi\n')
            self.assertEqual(parse_usage([root / 'top.txt'])[('kafka', 'kafka', 'kafka')]['cpu_m'], 300)
            quota = {'applied_standard_on_demand_vcpu_quota': 96.0, 'projected_total_vcpus': 84, 'reviewed_at_utc': 'fixture'}
            result = ledger(selection, [renders], root / 'pods.json', [root / 'top.txt'], sizes, quota)
        # keymanager 1000 + one kafka broker 500 + one zookeeper 150 + one sidecar 100 + platform (etcd 200 + canal 250 + istiod 500)
        self.assertEqual(result['rendered']['cpu_m'], 1000 + 500 + 150 + 100 + 950)
        self.assertEqual(result['sidecar_count'], 1)
        self.assertEqual(result['largest_job']['workload'], 'kernel-keygen')
        kafka = next(e for e in result['components'] if e['component'] == 'kafka')
        self.assertEqual({w['workload']: w['replicas'] for w in kafka['workloads']}, {'kafka': 1, 'kafka-zookeeper': 1})
        small, nano, full = result['sizes']['small'], result['sizes']['nano'], result['sizes']['full']
        # full keeps chart requests; its platform policy trims the sidecar (100 -> 10) and istiod (500 -> 100), plus the 500m Job.
        self.assertEqual(full['node_requests']['cpu_m'], 1000 + 500 + 150 + 10 + 200 + 250 + 100 + 500)
        self.assertEqual(full['workload_values'], {})
        self.assertEqual(small['workload_values']['keymanager']['resources.requests.cpu'], '400m')
        self.assertGreaterEqual(int(small['workload_values']['keymanager']['resources.requests.memory'][:-2]), 4400)
        self.assertEqual(nano['workload_values']['keymanager']['resources.requests.memory'], '1920Mi')
        self.assertEqual(small['quota']['headroom_vcpu'], 12)
        self.assertTrue(small['quota']['fits_alongside_reference'])
        self.assertFalse(full['quota']['fits_alongside_reference'])


if __name__ == '__main__':
    unittest.main()

"""The selected full wait needs the reviewed Main contract and kubeconfig."""
import json
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from profile_verify import verify


class ProfileVerify(unittest.TestCase):
    def test_real_main_only_collector_verifies_a_ready_workload(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); root.chmod(0o700)
            image = 'fixture/app@sha256:' + 'a'*64
            contract = {'schema_version': 1, 'version': 'profile-fixture', 'cluster': 'main',
                        'cluster_uid': 'fixture-cluster', 'resources': [{
                            'kind': 'Deployment', 'namespace': 'demo', 'name': 'app',
                            'replicas': 1, 'images': [image]}]}
            records = []
            for name, raw in [('kubectl', b'fixture tool'), ('main.kubeconfig', b'fixture config'),
                              ('workloads.json', json.dumps(contract).encode())]:
                path = root/name; path.write_bytes(raw); path.chmod(0o600)
                records.append({'path': str(path), 'sha256': hashlib.sha256(raw).hexdigest(),
                                'private': name != 'kubectl'})
            review = {'bound_files': records, 'bootstrap': {'kubernetes': {
                'kubectl': records[0], 'kubeconfigs': {'main': records[1]}},
                'workload_contract': records[2]}}
            deployment = {'kind': 'Deployment', 'apiVersion': 'apps/v1',
                          'metadata': {'name': 'app', 'namespace': 'demo', 'generation': 1, 'uid': 'deployment',
                                       'ownerReferences': [{'kind': 'StatefulSet', 'name': 'parent', 'uid': 'parent-uid'}]},
                          'spec': {'replicas': 1, 'template': {'spec': {'containers': [{'name': 'app', 'image': image}]}}},
                          'status': {'observedGeneration': 1, 'replicas': 1,
                                     'updatedReplicas': 1, 'readyReplicas': 1, 'availableReplicas': 1}}
            class Commands:
                work = root
                def invoke(self, phase, args, timeout=60):
                    if 'namespace' in args:
                        result = {'metadata': {'name': 'kube-system', 'uid': 'fixture-cluster'}}
                    elif 'get' in args and args[args.index('get') + 1] in ('deployments', 'statefulsets', 'daemonsets', 'jobs'):
                        resource = args[args.index('get') + 1]
                        kind = {'deployments': 'Deployment', 'statefulsets': 'StatefulSet',
                                'daemonsets': 'DaemonSet', 'jobs': 'Job'}[resource]
                        result = {'kind': kind + 'List', 'items': [deployment] if kind == 'Deployment' else []}
                    elif 'statefulset' in args:
                        result = {'kind': 'StatefulSet', 'metadata': {'name': 'parent', 'namespace': 'demo', 'uid': 'parent-uid'}}
                    elif 'replicasets' in args:
                        result = {'items': [{'metadata': {'uid': 'rs', 'ownerReferences': [{'uid': 'deployment', 'controller': True}]}}]}
                    elif 'pods' in args:
                        result = {'items': [{'metadata': {'ownerReferences': [{'uid': 'rs', 'controller': True}]},
                            'spec': {'containers': [{'name': 'app', 'image': image}]},
                            'status': {'containerStatuses': [{'name': 'app', 'imageID': 'sha256:' + 'a'*64}]}}]}
                    else:
                        result = deployment
                    return json.dumps(result).encode()
            self.assertEqual(verify(review, Commands())['workloads'], 1)

    def test_workload_owner_reference_must_match_the_resolved_live_uid(self):
        from reference_collectors import KubernetesCollector
        from reference_release import ReleaseCollector
        contract = {'schema_version': 1, 'version': 'fixture', 'cluster': 'main', 'cluster_uid': 'fixture',
                    'resources': [{'kind': 'Deployment', 'namespace': 'demo', 'name': 'app', 'replicas': 1,
                                   'images': ['fixture/app@sha256:' + 'a'*64],
                                   'owner': {'kind': 'StatefulSet', 'namespace': 'demo', 'name': 'parent'}}]}
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); root.chmod(0o700)
            rows = []
            for name, value in [('contract', json.dumps(contract).encode()), ('kubectl', b'k'), ('config', b'c')]:
                path = root/name; path.write_bytes(value); path.chmod(0o600)
                rows.append({'path': str(path), 'sha256': hashlib.sha256(value).hexdigest()})
            class Commands:
                def invoke(self, phase, args, timeout=60):
                    if 'statefulset' in args:
                        uid = 'different-uid'
                        return json.dumps({'metadata': {'uid': uid, 'name': 'parent', 'namespace': 'demo'}}).encode()
                    return json.dumps({'kind': 'Deployment', 'apiVersion': 'apps/v1', 'metadata': {
                        'uid': 'app-uid', 'name': 'app', 'namespace': 'demo', 'generation': 1,
                        'ownerReferences': [{'kind': 'StatefulSet', 'name': 'parent', 'uid': 'stale-uid'}]}}).encode()
            kube = KubernetesCollector(Commands(), 'kubectl', {'main': rows[2]}, main_only=True)
            collector = ReleaseCollector.__new__(ReleaseCollector)
            collector.kubernetes, collector.contract, collector.path, collector.sha = kube, contract, Path(rows[0]['path']), rows[0]['sha256']
            collector.convergence_seconds = 60; collector.evidence_path = None
            with self.assertRaisesRegex(ValueError, 'owner differs'):
                collector.observe_workload('main', contract['resources'][0])

    def test_real_collector_rejects_an_unreviewed_workload_in_a_contract_namespace(self):
        from reference_collectors import KubernetesCollector
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); root.chmod(0o700)
            contract = {'schema_version': 1, 'version': 'fixture', 'cluster': 'main',
                        'cluster_uid': 'fixture', 'resources': [{'kind': 'Deployment',
                        'namespace': 'demo', 'name': 'app', 'replicas': 1,
                        'images': ['fixture/app@sha256:' + 'a'*64]}]}
            path = root / 'workloads.json'
            raw = json.dumps(contract).encode(); path.write_bytes(raw); path.chmod(0o600)
            class Commands:
                def invoke(self, phase, args, timeout=60):
                    resource = args[args.index('get') + 1]
                    kind = {'deployments': 'Deployment', 'statefulsets': 'StatefulSet',
                            'daemonsets': 'DaemonSet', 'jobs': 'Job'}[resource]
                    item = {'kind': kind, 'metadata': {'namespace': 'demo', 'name': 'stray'}}
                    outside = {'kind': kind, 'metadata': {'namespace': 'third-party', 'name': 'outside'}}
                    items = [item, outside] if kind == 'Job' else []
                    return json.dumps({'kind': kind + 'List', 'items': items}).encode()
            collector = KubernetesCollector(Commands(), 'kubectl', {'main': {'path': str(path),
                'sha256': hashlib.sha256(raw).hexdigest()}}, main_only=True)
            self.assertEqual(collector.reject_unexpected_workloads(str(path), hashlib.sha256(raw).hexdigest(), 'main'),
                             {'owned_count': 1, 'owned': [{'kind': 'Job', 'namespace': 'demo', 'name': 'stray'}],
                              'owned_truncated': False, 'outside_count': 1,
                              'outside': [{'kind': 'Job', 'namespace': 'third-party', 'name': 'outside'}],
                              'outside_truncated': False})

    def test_malformed_list_item_fails_closed(self):
        from reference_collectors import KubernetesCollector
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); root.chmod(0o700)
            contract = {'schema_version': 1, 'version': 'fixture', 'cluster': 'main',
                        'cluster_uid': 'fixture', 'resources': [{'kind': 'Deployment',
                        'namespace': 'demo', 'name': 'app', 'replicas': 1,
                        'images': ['fixture/app@sha256:' + 'a'*64]}]}
            path = root / 'workloads.json'
            raw = json.dumps(contract).encode(); path.write_bytes(raw); path.chmod(0o600)
            class Commands:
                def invoke(self, phase, args, timeout=60):
                    resource = args[args.index('get') + 1]
                    kind = {'deployments': 'Deployment', 'statefulsets': 'StatefulSet',
                            'daemonsets': 'DaemonSet', 'jobs': 'Job'}[resource]
                    return json.dumps({'kind': kind + 'List', 'items': [None]}).encode()
            collector = KubernetesCollector(Commands(), 'kubectl', {'main': {'path': str(path),
                'sha256': hashlib.sha256(raw).hexdigest()}}, main_only=True)
            with self.assertRaisesRegex(ValueError, 'Malformed workload inventory item'):
                collector.reject_unexpected_workloads(str(path), hashlib.sha256(raw).hexdigest(), 'main')

    def test_only_bound_main_contract_reaches_30_minute_collector(self):
        with tempfile.TemporaryDirectory() as folder:
            records = [{'path': str(Path(folder) / name), 'sha256': str(index)*64, 'private': index != 1}
                       for index, name in enumerate(('main.kubeconfig', 'kubectl', 'workloads.json'), 1)]
            review = {'bound_files': records, 'bootstrap': {'kubernetes': {
                'kubectl': records[1], 'kubeconfigs': {'main': records[0]}},
                'workload_contract': records[2]}}
            commands = SimpleNamespace(work=Path(folder))
            with patch('profile_verify.read_bound', return_value=b'{}'), \
                 patch('profile_verify.KubernetesCollector') as kubernetes, \
                 patch('profile_verify.ReleaseCollector') as collector:
                kubernetes.return_value.reject_unexpected_workloads.return_value = []
                collector.return_value.verify.return_value = json.dumps({'workloads': [
                    {'namespace': 'ida', 'name': 'ida-auth', 'image_comparison': {
                        'controller_images_match_review': True,
                        'pod_images': {'status': 'different', 'difference_count': 2}}},
                    {'namespace': 'pms', 'name': 'pms-partner', 'image_comparison': {
                        'controller_images_match_review': True,
                        'pod_images': {'status': 'unavailable', 'difference_count': 0}}}]}).encode()
                result = verify(review, commands)
                self.assertEqual(result['workloads'], 2)
                self.assertEqual(result['image_comparison'], {
                    'different_count': 1, 'unavailable_count': 1,
                    'different_workloads': ['ida/ida-auth']})
                self.assertEqual(collector.call_args.kwargs['convergence_seconds'], 1800)
                review['bound_files'] = records[:-1]
                with self.assertRaisesRegex(ValueError, 'absent'):
                    verify(review, commands)

"""Exercise rollout convergence and first-pass protected diagnostics."""
import json
import tempfile
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT/'scripts/operations'))
from reference_release import ReleaseCollector, WorkloadPending


class WorkloadWait(unittest.TestCase):
    def workload(self, name, ready):
        image = 'fixture/image@sha256:'+'a'*64
        return {'kind': 'Deployment', 'apiVersion': 'apps/v1',
            'metadata': {'name': name, 'namespace': 'demo', 'generation': 2, 'uid': name},
            'spec': {'replicas': 1, 'selector': {'matchLabels': {'app': name}},
                     'template': {'spec': {'containers': [{'name': 'app', 'image': image}]}}},
            'status': {'observedGeneration': 2 if ready else 1, 'replicas': 1,
                       'updatedReplicas': 1 if ready else 0, 'readyReplicas': int(ready),
                       'availableReplicas': int(ready)}}

    def collector(self, recover, unexpected=None):
        rows = [{'kind': 'Deployment', 'namespace': 'demo', 'name': name, 'replicas': 1,
                 'images': ['fixture/image@sha256:'+'a'*64]} for name in ('first', 'second')]
        seen, diagnostics = {}, []
        def obj(cluster, args):
            if args[:3] == ['get', 'namespace', 'kube-system']:
                return {'metadata': {'name': 'kube-system', 'uid': 'cluster'}}
            if args[:2] == ['get', 'replicasets']:
                return {'items': [{'metadata': {'uid': name+'-rs', 'ownerReferences': [{'uid': name, 'controller': True}]}} for name in ('first', 'second')]}
            if args[:2] == ['get', 'pods']:
                if len(args) == 4:
                    return {'items': [{'metadata': {'ownerReferences': [{'uid': name+'-rs', 'controller': True}]},
                        'spec': {'containers': [{'name': 'app', 'image': 'fixture/image@sha256:'+'a'*64}]},
                        'status': {'containerStatuses': [{'name': 'app', 'imageID': 'sha256:'+'a'*64}]}} for name in ('first', 'second')]}
                name = args[-1].split('=')[1]
                return {'items': [{'metadata': {'name': name+'-pod'}, 'status': {'phase': 'Running',
                    'containerStatuses': [{'name': 'app', 'ready': False}]}}]}
            name = args[2]
            seen[name] = seen.get(name, 0)+1
            return self.workload(name, recover and seen[name] > 1)
        census = unexpected if isinstance(unexpected, dict) else {
            'owned_count': len(unexpected or []), 'owned': [{'kind': row.split('/')[0], 'namespace': row.split('/')[1],
                'name': row.split('/')[2]} for row in (unexpected or [])], 'owned_truncated': False,
            'outside_count': 0, 'outside': [], 'outside_truncated': False}
        kube = types.SimpleNamespace(obj=obj, call=lambda cluster, args: diagnostics.append(args) or b'',
            reject_unexpected_workloads=lambda path, sha, cluster, kit_workloads=frozenset(): census)
        collector = ReleaseCollector.__new__(ReleaseCollector)
        collector.kubernetes, collector.version, collector.sha = kube, 'v', 'hash'
        collector.path = Path('fixture-contract.json')
        collector.convergence_seconds = 300
        collector.contract = {'cluster': 'main', 'cluster_uid': 'cluster', 'resources': rows}
        collector.preflight = lambda: None
        return collector, seen, diagnostics

    def test_reports_all_pending_and_captures_logs_on_first_scan(self):
        collector, seen, diagnostics = self.collector(False)
        clock = types.SimpleNamespace(monotonic=iter([0, 301]).__next__, sleep=lambda _: None)
        with patch('reference_release.time', clock), self.assertRaises(ValueError) as error:
            collector.verify()
        self.assertIn('demo/first', str(error.exception))
        self.assertIn('demo/second', str(error.exception))
        self.assertEqual(seen, {'first': 1, 'second': 1})
        logs = [args for args in diagnostics if args[0] == 'logs']
        self.assertEqual(len(logs), 4)
        self.assertEqual(sum('--previous' in args for args in logs), 2)

    def test_failure_writes_sanitized_counts_and_statuses(self):
        collector, _, _ = self.collector(False, ['Job/demo/stray'])
        with tempfile.TemporaryDirectory() as directory:
            collector.evidence_path = Path(directory) / 'status.json'
            clock = types.SimpleNamespace(monotonic=iter([0, 301]).__next__, sleep=lambda _: None)
            with patch('reference_release.time', clock), self.assertRaises(ValueError):
                collector.verify()
            report = json.loads(collector.evidence_path.read_text())
            self.assertEqual((report['status'], report['expected_count'], report['matched_count']), ('failed', 2, 0))
            self.assertEqual([row['status'] for row in report['workloads']], ['pending', 'pending'])
            self.assertEqual(report['unexpected_workloads']['owned'][0]['name'], 'stray')
            self.assertEqual(report['unexpected_workloads_outcome'], 'failed')
            self.assertEqual(collector.evidence_path.stat().st_mode & 0o777, 0o600)

    def test_success_records_each_matched_workload(self):
        collector, _, _ = self.collector(True)
        with tempfile.TemporaryDirectory() as directory:
            collector.evidence_path = Path(directory) / 'status.json'
            clock = types.SimpleNamespace(monotonic=iter([0, 1]).__next__, sleep=lambda _: None)
            with patch('reference_release.time', clock):
                collector.verify()
            report = json.loads(collector.evidence_path.read_text())
            self.assertEqual((report['status'], report['expected_count'], report['matched_count']), ('verified', 2, 2))
            self.assertTrue(all(row['status'] == 'matched' for row in report['workloads']))
            self.assertEqual(report['unexpected_workloads_outcome'], 'clear')

    def test_unexpected_workload_fails_after_recording_expected_matches(self):
        collector, _, _ = self.collector(True, ['Job/demo/stray'])
        with tempfile.TemporaryDirectory() as directory:
            collector.evidence_path = Path(directory) / 'status.json'
            clock = types.SimpleNamespace(monotonic=iter([0, 1]).__next__, sleep=lambda _: None)
            with patch('reference_release.time', clock), self.assertRaisesRegex(ValueError, 'Unexpected workloads'):
                collector.verify()
            report = json.loads(collector.evidence_path.read_text())
            self.assertEqual((report['status'], report['expected_count'], report['matched_count']),
                             ('unexpected_workloads', 2, 2))
            self.assertEqual(report['unexpected_workloads']['owned'][0]['name'], 'stray')

    def test_outside_namespace_extras_are_reported_without_failing(self):
        census = {'owned_count': 0, 'owned': [], 'owned_truncated': False,
                  'outside_count': 1, 'outside': [{'kind': 'Job', 'namespace': 'third-party', 'name': 'other'}],
                  'outside_truncated': False}
        collector, _, _ = self.collector(True, census)
        result = json.loads(collector.verify())
        self.assertEqual(result['status'], 'verified')
        self.assertEqual(result['unexpected_workloads']['outside_count'], 1)
        self.assertEqual(result['unexpected_workloads_outcome'], 'outside_reported')

    def test_transient_rollouts_are_rechecked_until_ready(self):
        collector, seen, diagnostics = self.collector(True)
        clock = types.SimpleNamespace(monotonic=iter([0, 1]).__next__, sleep=lambda _: None)
        with patch('reference_release.time', clock):
            result = json.loads(collector.verify())
        self.assertEqual(result['status'], 'verified')
        self.assertEqual(seen, {'first': 2, 'second': 2})
        self.assertEqual(len(result['workloads']), 2)

    def test_same_name_different_kinds_preserves_both_results_and_diagnostics(self):
        collector, _, _ = self.collector(True)
        collector.contract['resources'][1].update(kind='Job', name='first')
        collector.observe_workload = lambda cluster, expected: {'_kit_image_verification': 'verified'}
        result = json.loads(collector.verify())
        self.assertEqual({(row['kind'], row['namespace'], row['name']) for row in result['workloads']},
                         {('Deployment', 'demo', 'first'), ('Job', 'demo', 'first')})
        def pending(cluster, expected):
            raise WorkloadPending(expected['kind'] + ' diagnostic', {})
        collector.observe_workload = pending
        collector.pod_summary = lambda cluster, expected, actual: ' details-' + expected['kind']
        clock = types.SimpleNamespace(monotonic=iter([0, 301]).__next__, sleep=lambda _: None)
        with patch('reference_release.time', clock), self.assertRaises(ValueError) as error:
            collector.verify()
        self.assertIn('Deployment diagnostic) details-Deployment', str(error.exception))
        self.assertIn('Job diagnostic) details-Job', str(error.exception))

    def test_previously_ready_workload_is_rechecked_after_another_recovers(self):
        collector, _, _ = self.collector(True)
        calls = {}
        original = collector.observe_workload
        def observe(cluster, expected):
            name = expected['name']
            calls[name] = calls.get(name, 0)+1
            if name == 'first':
                return self.workload(name, True)
            return original(cluster, expected)
        collector.observe_workload = observe
        clock = types.SimpleNamespace(monotonic=iter([0, 1]).__next__, sleep=lambda _: None)
        with patch('reference_release.time', clock):
            result = json.loads(collector.verify())
        self.assertEqual(result['status'], 'verified')
        self.assertEqual(calls, {'first': 2, 'second': 3})


if __name__ == '__main__':
    unittest.main()

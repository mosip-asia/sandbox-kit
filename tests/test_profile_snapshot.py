"""The cluster snapshot summarises capacity, stuck pods, Jobs and warnings without echoing specs or secrets."""
from pathlib import Path
import json
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
import profile_snapshot as snapshot
from profile_snapshot import cpu, memory, summarise, redact, volume_rows, log_targets, LOG_BYTES, plan_inventory


def pod(name, node='n1', phase='Running', ready=True, cpu_request='250m', mem_request='512Mi', waiting=None, message=None):
    status = {'phase': phase, 'containerStatuses': [{'name': 'c', 'ready': ready, 'restartCount': 2,
                                                     'state': {'waiting': {'reason': waiting}} if waiting else {'running': {}}}]}
    if message:
        status['conditions'] = [{'type': 'PodScheduled', 'status': 'False', 'message': message}]
    spec = {'nodeName': node, 'containers': [{'name': 'c', 'env': [{'name': 'PASSWORD', 'value': 'do-not-leak'}],
                                              'resources': {'requests': {'cpu': cpu_request, 'memory': mem_request}}}]}
    return {'metadata': {'namespace': 'ns', 'name': name}, 'spec': spec, 'status': status}


class Snapshot(unittest.TestCase):
    def test_saved_plan_inventory_compares_names_only_and_reports_untracked_resources(self):
        plan = {'resource_changes': [
            {'type': 'kubernetes_namespace_v1', 'address': 'ns.main', 'change': {'actions': ['create'],
             'after': {'metadata': [{'name': 'mosip'}]}}},
            {'type': 'kubernetes_secret_v1', 'address': 'secret.main', 'change': {'actions': ['create'],
             'after': {'metadata': [{'namespace': 'mosip', 'name': 'app'}], 'data': {'password': 'never-output'}}}},
            {'type': 'helm_release', 'address': 'helm.main', 'change': {'actions': ['create'],
             'after': {'namespace': 'mosip', 'name': 'api'}}},
            {'type': 'aws_route53_record', 'address': 'dns.main', 'change': {'actions': ['create'], 'after': {}}},
        ]}
        inventory = {'namespaces': [{'metadata': {'name': 'mosip'}}],
                     'secrets': [{'metadata': {'namespace': 'mosip', 'name': 'app'}}],
                     'config_maps': [], 'storage_classes_raw': [],
                     'helm_releases': [{'namespace': 'mosip', 'name': 'api', 'status': 'deployed'}]}
        result = plan_inventory(plan, inventory)
        self.assertTrue(result['consistent'])
        self.assertEqual(result['tracked_resources'], 3)
        self.assertEqual(result['untracked_resources'], ['dns.main'])
        self.assertNotIn('never-output', json.dumps(result))

    def test_saved_plan_inventory_fails_when_a_planned_resource_is_absent(self):
        plan = {'resource_changes': [{'type': 'helm_release', 'address': 'helm.main',
                 'change': {'actions': ['create'], 'after': {'namespace': 'mosip', 'name': 'api'}}}]}
        inventory = {'namespaces': [], 'secrets': [], 'config_maps': [], 'storage_classes_raw': [], 'helm_releases': []}
        with self.assertRaisesRegex(ValueError, 'differs from the saved plan'):
            plan_inventory(plan, inventory)

    def test_quantities(self):
        self.assertEqual((cpu('250m'), cpu('2'), cpu(None)), (250, 2000, 0))
        self.assertEqual((memory('1Gi'), memory('512Mi'), memory('1000'), memory(None)), (2**30, 2**29, 1000, 0))

    def test_summary_reports_headroom_stuck_pods_jobs_and_warnings_without_specs(self):
        nodes = {'items': [{'metadata': {'name': 'n1'}, 'status': {
            'allocatable': {'cpu': '8', 'memory': '64Gi'}, 'nodeInfo': {'kubeletVersion': 'v1.28.9+rke2r1'},
            'conditions': [{'type': 'Ready', 'status': 'True'}]}}]}
        pods = {'items': [pod('ok'), pod('stuck', node=None, phase='Pending', ready=False,
                                         message='0/1 nodes are available: 1 Insufficient cpu.'),
                          pod('crash', ready=False, waiting='CrashLoopBackOff'), pod('done', phase='Succeeded', ready=False)]}
        jobs = {'items': [{'metadata': {'namespace': 'keymanager', 'name': 'kernel-keygen'},
                           'status': {'active': 1, 'conditions': []}}]}
        events = {'items': [{'metadata': {'namespace': 'ns'}, 'involvedObject': {'name': 'stuck'}, 'reason': 'FailedScheduling',
                             'count': 3, 'message': 'Insufficient cpu', 'lastTimestamp': '2026-11-13T00:00:00Z'}]}
        report = summarise(nodes, pods, jobs, events)
        node = report['nodes'][0]
        self.assertEqual((node['allocatable_cpu_m'], node['requested_cpu_m'], node['pods']), (8000, 500, 2))
        names = {row['name']: row for row in report['not_ready_pods']}
        self.assertEqual(set(names), {'stuck', 'crash'})
        self.assertIn('Insufficient cpu', names['stuck']['scheduler'])
        self.assertEqual(names['crash']['waiting'], [('c', 'CrashLoopBackOff')])
        self.assertEqual(report['jobs'][0]['succeeded'], 0)
        self.assertEqual(report['warning_events'][0]['reason'], 'FailedScheduling')
        self.assertNotIn('do-not-leak', str(report))


if __name__ == '__main__':
    unittest.main()


class SnapshotLogsAndVolumes(unittest.TestCase):
    def test_redaction_masks_credentials_and_keeps_the_error(self):
        text = ('connect failed password=hunter2 host=db\nAuthorization: Bearer abc.def.ghi\n'
                'key AKIAABCDEFGHIJKLMNOP\n-----BEGIN OPENSSH PRIVATE KEY-----\nERROR: relation missing')
        out = redact(text)
        for leaked in ('hunter2', 'abc.def.ghi', 'AKIAABCDEFGHIJKLMNOP', 'PRIVATE KEY'):
            self.assertNotIn(leaked, out)
        self.assertIn('connect failed password=<redacted> host=db', out)
        self.assertIn('ERROR: relation missing', out)
        self.assertLessEqual(len(redact('x' * 10 * LOG_BYTES)), LOG_BYTES)

    def test_logs_are_read_only_for_failed_or_crash_looping_pods(self):
        stuck = [{'namespace': 'a', 'name': 'failed', 'phase': 'Failed', 'waiting': []},
                 {'namespace': 'a', 'name': 'crash', 'phase': 'Running', 'waiting': [('c', 'CrashLoopBackOff')]},
                 {'namespace': 'a', 'name': 'pull', 'phase': 'Pending', 'waiting': [('c', 'ImagePullBackOff')]},
                 {'namespace': 'a', 'name': 'pending', 'phase': 'Pending', 'waiting': [('c', 'PodInitializing')]}]
        self.assertEqual(log_targets(stuck), [('a', 'failed'), ('a', 'crash'), ('a', 'pull')])
        self.assertEqual(len(log_targets([dict(stuck[0], name=str(i)) for i in range(30)])), 12)

    def test_volume_rows_report_claim_state_and_default_class_only(self):
        claims = {'items': [{'metadata': {'namespace': 'kafka', 'name': 'data-kafka-0'},
                             'spec': {'storageClassName': 'nfs-csi', 'resources': {'requests': {'storage': '8Gi'}}},
                             'status': {'phase': 'Pending'}}]}
        classes = {'items': [{'metadata': {'name': 'nfs-csi', 'annotations': {'storageclass.kubernetes.io/is-default-class': 'true'}},
                              'provisioner': 'nfs.csi.k8s.io', 'parameters': {'server': '10.0.0.1'}}]}
        rows = volume_rows(claims, classes)
        self.assertEqual(rows['claims'][0], {'namespace': 'kafka', 'name': 'data-kafka-0', 'phase': 'Pending',
                                             'storage_class': 'nfs-csi', 'request': '8Gi'})
        self.assertEqual(rows['storage_classes'], [{'name': 'nfs-csi', 'provisioner': 'nfs.csi.k8s.io', 'default': True}])
        self.assertNotIn('10.0.0.1', str(rows))


class SnapshotClusters(unittest.TestCase):
    """A reference review carries the Main and Observation handoffs; the snapshot reads only the stage's own cluster."""
    def run_snapshot(self, handoffs, cluster):
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from unittest import mock
        seen = []

        class Collector:
            def __init__(self, commands, kubectl, kubeconfigs, main_only=False):
                seen.append(('topology', main_only, sorted(kubeconfigs)))

            def obj(self, which, arguments):
                seen.append(('obj', which))
                return {'items': []}

            def call(self, which, arguments):
                seen.append(('call', which))
                return b''

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rows = {n: {'path': str(root / n), 'sha256': 'a' * 64} for n in ('kubectl',) + tuple(handoffs)}
            review = {'bound_files': list(rows.values()),
                      'bootstrap': {'kubernetes': {'kubectl': rows['kubectl'], 'kubeconfigs': {n: rows[n] for n in handoffs}}}}
            with mock.patch.object(snapshot, 'KubernetesCollector', Collector), mock.patch.object(snapshot, 'read_bound', lambda *a, **k: b''):
                snapshot.snapshot(review, SimpleNamespace(work=root), None, cluster=cluster)
        return seen

    def test_a_reference_review_reads_only_the_named_cluster_through_the_two_handoff_topology(self):
        for cluster in ('main', 'observ'):
            seen = self.run_snapshot(('main', 'observ'), cluster)
            self.assertIn(('topology', False, ['main', 'observ']), seen)
            self.assertEqual({row[1] for row in seen if row[0] in ('obj', 'call')}, {cluster})

    def test_a_selection_review_keeps_the_single_handoff_topology(self):
        seen = self.run_snapshot(('main',), 'main')
        self.assertIn(('topology', True, ['main']), seen)

    def test_an_absent_or_unknown_cluster_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'cluster kubeconfig required'):
            self.run_snapshot(('main',), 'observ')
        with self.assertRaisesRegex(ValueError, 'cluster kubeconfig required'):
            self.run_snapshot(('main', 'observ'), 'rancher')

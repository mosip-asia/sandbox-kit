"""Image differences are summarized without changing workload readiness."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from reference_release import ReleaseCollector, locked_proxy_digest


class PodImages(unittest.TestCase):
    def setUp(self):
        self.image = 'registry/app@sha256:' + 'a' * 64
        self.init = 'registry/init@sha256:' + 'b' * 64
        self.controller = {'kind': 'Deployment', 'apiVersion': 'apps/v1',
            'metadata': {'uid': 'deployment', 'name': 'app', 'namespace': 'demo', 'generation': 1},
            'status': {'observedGeneration': 1, 'replicas': 1, 'updatedReplicas': 1,
                       'readyReplicas': 1, 'availableReplicas': 1},
            'spec': {'replicas': 1, 'selector': {'matchLabels': {'app': 'app'}}, 'template': {'spec': {
            'containers': [{'name': 'app', 'image': self.image}],
            'initContainers': [{'name': 'init', 'image': self.init}]}}}}
        self.expected = {'kind': 'Deployment', 'namespace': 'demo', 'name': 'app',
                         'images': [self.image, self.init], 'replicas': 1}
        self.pod = {'metadata': {'ownerReferences': [{'uid': 'rs', 'controller': True}]},
            'spec': copy.deepcopy(self.controller['spec']['template']['spec']),
            'status': {'containerStatuses': [{'name': 'app', 'imageID': 'containerd://sha256:' + 'a' * 64}],
                       'initContainerStatuses': [{'name': 'init', 'imageID': 'sha256:' + 'b' * 64}]}}
        self.pods = [self.pod]
        self.collector = ReleaseCollector.__new__(ReleaseCollector)
        self.collector.kubernetes = self
        self.injection_enabled = False

    def obj(self, cluster, args):
        if args[1] == 'namespace':
            return {'metadata': {'labels': {'istio-injection': 'enabled' if self.injection_enabled else 'disabled'}}}
        if args[1] == 'deployment':
            return self.controller
        if args[1] == 'replicasets':
            return {'items': [{'metadata': {'uid': 'rs', 'ownerReferences': [
                {'uid': 'deployment', 'controller': True}]}}]}
        return {'items': self.pods}

    def verify(self):
        return self.collector.verify_pod_images('main', self.expected, self.controller)

    def test_owned_pod_and_init_image_ids_match(self):
        self.verify()

    def test_controller_image_difference_does_not_fail_ready_workload(self):
        self.controller['spec']['template']['spec']['containers'][0]['image'] = 'registry/app@sha256:' + 'c' * 64
        actual = self.collector.observe_workload('main', self.expected)
        self.assertEqual(actual['status']['readyReplicas'], 1)
        self.assertFalse(actual['_kit_image_verification']['controller_images_match_review'])

    def test_wrong_or_missing_image_id_is_reported(self):
        self.pod['status']['containerStatuses'][0]['imageID'] = 'sha256:' + 'c' * 64
        self.assertEqual(self.verify()['status'], 'different')
        self.pod['status']['containerStatuses'][0]['imageID'] = ''
        report = self.verify()
        self.assertEqual(report['status'], 'different')
        self.assertIn('image_id_unavailable', [r['kind'] for r in report['differences']])

    def test_unrelated_pod_cannot_satisfy_workload(self):
        self.pod['metadata']['ownerReferences'][0]['uid'] = 'unrelated'
        self.assertEqual(self.verify()['status'], 'unavailable')

    def test_pod_container_substitution_is_reported(self):
        self.pod['spec']['initContainers'][0]['image'] = self.image
        report = self.verify()
        self.assertEqual(report['status'], 'different')
        self.assertIn('controller_image_difference', [r['kind'] for r in report['differences']])

    def test_additional_containers_are_reported_without_namespace_allowlists(self):
        self.injection_enabled = True
        self.pod['spec']['containers'].append({'name': 'istio-proxy', 'image': 'istio/proxyv2:1.20.3'})
        self.pod['spec']['initContainers'].append({'name': 'istio-init', 'image': 'istio/proxyv2:1.20.3'})
        self.pod['status']['containerStatuses'].append({'name': 'istio-proxy', 'imageID': 'sha256:' + 'c' * 64})
        self.pod['status']['initContainerStatuses'].append({'name': 'istio-init', 'imageID': 'sha256:' + 'd' * 64})
        report = self.verify()
        self.assertEqual(report['status'], 'different')
        self.assertTrue(any(r['kind'] == 'additional_pod_containers' for r in report['differences']))
        self.injection_enabled = False
        report = self.verify()
        self.assertEqual(report['status'], 'different')

    def inject(self, image=None, running=None, names=('istio-proxy', 'istio-init')):
        """The pod as the mesh injector leaves it: the pinned proxy as a sidecar and as the init container."""
        digest = locked_proxy_digest()
        image = image or 'docker.io/istio/proxyv2:1.22.0@sha256:' + digest
        for containers, statuses, name in (('containers', 'containerStatuses', names[0]), ('initContainers', 'initContainerStatuses', names[1])):
            self.pod['spec'][containers].append({'name': name, 'image': image})
            self.pod['status'][statuses].append({'name': name, 'imageID': running or 'docker.io/istio/proxyv2@sha256:' + digest})

    def reasons(self, report):
        return sorted({row['reason'] for difference in report['differences'] for row in difference.get('containers', [])})

    def test_the_locked_mesh_injection_in_an_enabled_namespace_is_the_reviewed_baseline(self):
        self.injection_enabled = True
        self.inject()
        report = self.verify()
        self.assertEqual((report['status'], report['difference_count'], report['reviewed_mesh_injected_pods']), ('match', 0, 1))

    def test_every_departure_from_the_locked_injection_stays_a_difference_with_its_name_image_and_reason(self):
        digest = locked_proxy_digest()
        other = 'sha256:' + 'e' * 64
        for enabled, arguments, expected in (
                (False, {}, 'namespace_not_injection_enabled'),
                (True, {'image': 'docker.io/istio/proxyv2:1.22.0'}, 'image_not_the_locked_mesh_proxy'),
                (True, {'image': 'attacker/proxyv2@' + other}, 'image_not_the_locked_mesh_proxy'),
                (True, {'running': other}, 'running_image_not_the_locked_mesh_proxy'),
                (True, {'names': ('istio-proxy-2', 'setup')}, 'unknown_container')):
            with self.subTest(expected=expected, arguments=arguments):
                self.setUp()
                self.injection_enabled = enabled
                self.inject(**arguments)
                report = self.verify()
                self.assertEqual((report['status'], report['difference_count'], self.reasons(report)), ('different', 2, [expected]))
                self.assertNotIn('reviewed_mesh_injected_pods', report)
        self.setUp()
        self.injection_enabled = True
        self.inject()
        self.pod['spec']['containers'].append({'name': 'extra', 'image': 'x@sha256:' + digest})
        self.pod['status']['containerStatuses'].append({'name': 'extra', 'imageID': 'sha256:' + digest})
        report = self.verify()
        self.assertEqual((report['difference_count'], self.reasons(report)), (1, ['unknown_container']))

    def test_an_unreadable_namespace_leaves_the_other_differences_in_the_report(self):
        self.injection_enabled = True
        self.inject()
        self.pod['status']['containerStatuses'][0]['imageID'] = 'sha256:' + 'c' * 64
        original = self.obj

        def obj(cluster, args):
            if args[1] == 'namespace':
                raise RuntimeError('forbidden')
            return original(cluster, args)
        self.obj = obj
        report = self.verify()
        self.assertIn('image_id_difference', [row['kind'] for row in report['differences']])
        self.assertEqual(self.reasons(report), ['namespace_unreadable'])

    def test_the_expected_proxy_is_the_one_the_mesh_configuration_pins(self):
        import json
        kit = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(kit / 'scripts/implementation'))
        import build_prerequisite_inputs as mesh
        lock = json.loads((kit / 'upstream-lock.json').read_text())
        self.assertEqual(mesh.image(lock, 'docker.io/istio/proxyv2:1.22.0').split('@', 1)[1], 'sha256:' + locked_proxy_digest())
        self.assertIn("image(lock, 'docker.io/istio/proxyv2:1.22.0')", (kit / 'scripts/implementation/build_prerequisite_inputs.py').read_text())

    def test_unknown_container_is_reported(self):
        self.injection_enabled = True
        self.pod['spec']['containers'].append({'name': 'unreviewed-sidecar', 'image': 'example/sidecar:1'})
        report = self.verify()
        self.assertEqual(report['status'], 'different')

    def test_multiple_regular_containers_are_checked_by_name(self):
        sidecar = 'registry/sidecar@sha256:' + 'c' * 64
        self.expected['images'].append(sidecar)
        self.controller['spec']['template']['spec']['containers'].append({'name': 'sidecar', 'image': sidecar})
        self.pod['spec']['containers'].append({'name': 'sidecar', 'image': sidecar})
        self.pod['status']['containerStatuses'].append({'name': 'sidecar', 'imageID': 'sha256:' + 'c' * 64})
        self.assertEqual(self.verify()['status'], 'match')
        self.pod['status']['containerStatuses'][1]['imageID'] = 'sha256:' + 'a' * 64
        self.assertEqual(self.verify()['status'], 'different')

    def test_completed_job_without_retained_pods_reports_images_unavailable(self):
        self.expected['kind'] = 'Job'
        self.pods = []
        self.assertEqual(self.verify()['status'], 'unavailable')

    def test_completed_job_with_pod_checks_image_id(self):
        self.expected['kind'] = 'Job'
        self.pod['metadata']['ownerReferences'][0]['uid'] = 'deployment'
        self.pod['status']['initContainerStatuses'][0]['imageID'] = 'sha256:' + 'c' * 64
        self.assertEqual(self.verify()['status'], 'different')


if __name__ == '__main__': unittest.main()

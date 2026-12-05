"""Collector receipts bind cluster handoffs and reject unavailable/missing data."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from reference_collectors import KubernetesCollector


class Collectors(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name).resolve()
        self.kubeconfigs = {}
        for cluster in ('main', 'observ'):
            path = root / cluster; path.write_bytes(cluster.encode()); path.chmod(0o600)
            self.kubeconfigs[cluster] = {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
        self.calls = []
        self.response = {}
        case = self
        class Commands:
            def invoke(self, phase, argv, **kwargs):
                case.calls.append((phase, argv)); return json.dumps(case.response).encode()
        self.collector = KubernetesCollector(Commands(), '/reviewed/kubectl', self.kubeconfigs)

    def test_fingerprints_are_computed_from_collected_secret_bytes(self):
        self.response = {'metadata': {'name': 'db', 'namespace': 'postgres'},
                         'data': {'password': base64.b64encode(b'retained-secret').decode()}}
        refs = {'database': {'cluster': 'main', 'namespace': 'postgres', 'secret': 'db', 'key': 'password'}}
        result = self.collector.credential_fingerprints(refs)
        self.assertEqual(result, {'database': hashlib.sha256(b'retained-secret').hexdigest()})
        self.assertNotIn('retained-secret', json.dumps(result))
        self.response['data']['password'] = ''
        with self.assertRaises(ValueError): self.collector.credential_fingerprints(refs)
        self.response['metadata']['namespace'] = 'wrong'
        with self.assertRaises(ValueError): self.collector.credential_fingerprints(refs)

    def test_missing_or_unavailable_endpoints_fail(self):
        refs = {'postgres': {'cluster': 'main', 'namespace': 'postgres', 'service': 'postgres'}}
        self.response = {'metadata': {'name': 'postgres', 'namespace': 'postgres'}, 'subsets': [{'addresses': [{'ip': '10.20.1.3'}], 'ports': [{'port': 5433}]}]}
        self.assertEqual(self.collector.services(refs)['postgres']['endpoints'], ['10.20.1.3:5433'])
        self.response['subsets'][0]['notReadyAddresses'] = [{'ip': '10.20.1.4'}]
        with self.assertRaises(ValueError): self.collector.services(refs)
        self.response = {}
        with self.assertRaises(ValueError): self.collector.services(refs)

    def test_storage_reads_both_clusters_and_rejects_wrong_pv_binding(self):
        expected = {cluster: {'original_data_sha256': {'rwo': 'a' * 64}} for cluster in ('main', 'observ')}
        probes = {cluster: {'namespace': 'proof', 'pod': 'reader'} for cluster in ('main', 'observ')}
        wrong_binding = False
        def invoke(phase, argv, **kwargs):
            if 'exec' in argv: return ('a' * 64 + '  /rwo/proof\n').encode()
            if 'config' in argv: value = {'clusters': [{'name': 'reviewed-cluster'}]}
            elif 'nodes' in argv: value = {'items': [{'metadata': {'name': 'node-1'}}]}
            elif 'storageclasses' in argv: value = {'items': [{'metadata': {'name': 'nfs-csi'}, 'provisioner': 'nfs.csi.k8s.io'}]}
            elif 'pod' in argv:
                value = {'metadata': {'name': 'reader', 'namespace': 'proof'}, 'status': {'phase': 'Running'},
                         'spec': {'volumes': [{'name': 'data', 'persistentVolumeClaim': {'claimName': 'rwo'}}],
                                  'containers': [{'volumeMounts': [{'name': 'data', 'mountPath': '/rwo', 'readOnly': True}]}]}}
            elif 'pvc' in argv:
                value = {'metadata': {'uid': 'original-uid'}, 'spec': {'volumeName': 'owned-pv'}, 'status': {'phase': 'Bound'}}
            else:
                value = {'spec': {'claimRef': {'uid': 'wrong' if wrong_binding else 'original-uid', 'namespace': 'proof', 'name': 'rwo'},
                                  'csi': {'driver': 'nfs.csi.k8s.io', 'volumeAttributes': {'server': '10.20.1.3', 'share': '/owned'}}}}
            return json.dumps(value).encode()
        self.collector.commands.invoke = invoke
        result = self.collector.storage(expected, probes)
        self.assertEqual(set(result), {'main', 'observ'})
        self.assertEqual(result['observ']['claims'][0]['data_sha256'], 'a' * 64)
        wrong_binding = True
        with self.assertRaises(ValueError): self.collector.storage(expected, probes)

    def test_changed_kubeconfig_rejects_before_any_command(self):
        Path(self.kubeconfigs['main']['path']).write_bytes(b'changed')
        with self.assertRaises(ValueError): self.collector.obj('main', ['get', 'nodes'])
        self.assertEqual(self.calls, [])


if __name__ == '__main__': unittest.main()


class KitRoutingWorkloads(unittest.TestCase):
    """Found live (chain-45256486141, attempt 4): the Kit-owned census reported Deployment/admin/admin-proxy, which the Kit's routing manifest creates, as unexpected.
    The exemption is one reviewed constant, passed only by the reference profile's callers; every other caller's census is unchanged."""
    ADMIN_PROXY = ('Deployment', 'admin', 'admin-proxy')

    def census(self, items, cluster='main', kit_workloads=None):
        from reference_collectors import KubernetesCollector as Collector
        collector = Collector.__new__(Collector)
        by_kind = {'deployments': [], 'statefulsets': [], 'daemonsets': [], 'jobs': []}
        for kind, namespace, name in items:
            by_kind[kind.lower() + 's'].append({'kind': kind, 'metadata': {'namespace': namespace, 'name': name}})
        collector.obj = lambda c, args: {'kind': 'List', 'items': by_kind[args[1]]}
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); root.chmod(0o700)
            contract = {'schema_version': 1, 'cluster': cluster, 'resources': [{'kind': 'Deployment', 'namespace': 'admin', 'name': 'admin-hotlist'}]}
            raw = json.dumps(contract).encode(); path = root / 'contract.json'; path.write_bytes(raw); path.chmod(0o600)
            extra = () if kit_workloads is None else (kit_workloads,)
            return collector.reject_unexpected_workloads(path, hashlib.sha256(raw).hexdigest(), cluster, *extra)

    def test_without_the_reviewed_set_the_census_is_unchanged(self):
        found = self.census([('Deployment', 'admin', 'admin-hotlist'), ('Deployment', 'admin', 'admin-proxy')])
        self.assertEqual(found['owned'], [{'kind': 'Deployment', 'namespace': 'admin', 'name': 'admin-proxy'}])

    def test_the_reviewed_set_exempts_exactly_its_workloads_and_nothing_else(self):
        from reference_collectors import REFERENCE_ROUTING_WORKLOADS
        found = self.census([('Deployment', 'admin', 'admin-hotlist'), ('Deployment', 'admin', 'admin-proxy'), ('Deployment', 'admin', 'stray'),
                             ('StatefulSet', 'admin', 'admin-proxy'), ('Deployment', 'elsewhere', 'admin-proxy')], kit_workloads=REFERENCE_ROUTING_WORKLOADS)
        self.assertEqual(found['owned'], [{'kind': 'Deployment', 'namespace': 'admin', 'name': 'stray'}, {'kind': 'StatefulSet', 'namespace': 'admin', 'name': 'admin-proxy'}])
        self.assertEqual(found['outside_count'], 1)

    def test_each_cluster_gets_only_its_own_reviewed_set_and_only_for_the_reference_profile(self):
        from reference_collectors import reference_kit_workloads, REFERENCE_ROUTING_WORKLOADS
        self.assertEqual(reference_kit_workloads(REFERENCE, 'main'), REFERENCE_ROUTING_WORKLOADS)
        self.assertEqual(reference_kit_workloads(REFERENCE, 'observ'), frozenset({('Deployment', 'cattle-system', 'rancher-webhook')}))
        self.assertEqual(reference_kit_workloads(REFERENCE, 'elsewhere'), frozenset())
        for cluster in ('main', 'observ'):
            self.assertEqual(reference_kit_workloads('hackathon-small', cluster), frozenset())       # the baseline has no portals group, so no routing workload
        with self.assertRaises(Exception):
            reference_kit_workloads('no-such-environment', 'main')

    def test_a_selection_profile_with_the_portals_group_on_accepts_exactly_the_admin_proxy_its_plan_applies(self):
        """Found live (chain-45760872958): all 50 contract workloads matched, then verify failed on Deployment/admin/admin-proxy, created by the routing manifest of the portals plan."""
        from unittest import mock
        import kit_environments as ke
        import reference_collectors as rc
        base = ke.environment('hackathon-small', ke.load())
        for portals, expected in ((False, frozenset()), (True, frozenset({self.ADMIN_PROXY}))):
            declared = dict(base, optional_groups=dict(base.get('optional_groups', {}), portals=portals, **{'portal-services': False}))
            with self.subTest(portals=portals), mock.patch.object(ke, 'environment', return_value=declared):
                self.assertEqual(rc.selection_routing_workloads('hackathon-small'), expected)
                self.assertEqual(rc.reference_kit_workloads('hackathon-small', 'main'), expected)
                self.assertEqual(rc.reference_kit_workloads('hackathon-small', 'observ'), frozenset())
        found = self.census([('Deployment', 'admin', 'admin-proxy'), ('Deployment', 'admin', 'stray')], kit_workloads=frozenset({self.ADMIN_PROXY}))
        self.assertEqual([r['name'] for r in found['owned']], ['stray'])                              # still reports anything else in a Kit-owned namespace

    def test_every_routing_key_of_every_tier_plan_exists_in_the_manifest_and_only_the_admin_proxy_is_a_workload(self):
        """A new routing workload in any group state has to be reviewed (it appears here) or the census would fail a run on it."""
        manifests = json.loads((Path(__file__).resolve().parents[1] / 'terraform/modules/mosip-applications/routing.json').read_text())
        workloads = set()
        for path in (Path(__file__).resolve().parents[1] / 'terraform/profiles').glob('*/tiers*.json'):
            for key in json.loads(path.read_text()).get('routing_keys', []):
                self.assertIn(key, manifests, '%s: %s' % (path.name, key))
                if manifests[key]['kind'] in ('Deployment', 'StatefulSet', 'DaemonSet', 'Job'):
                    workloads.add((manifests[key]['kind'], manifests[key]['metadata']['namespace'], manifests[key]['metadata']['name']))
        self.assertEqual(workloads, {self.ADMIN_PROXY})

    def test_a_routing_key_missing_from_the_manifest_is_refused_not_ignored(self):
        from unittest import mock
        import reference_collectors as rc
        import profile_selection as ps
        real = Path.read_bytes
        def fake(self, *a):
            data = real(self, *a)
            return json.dumps({'routing_keys': ['nonexistent/object']}).encode() if self.name == 'tiers.otp.json' else data
        with mock.patch.object(Path, 'read_bytes', fake), self.assertRaises(ValueError):
            rc.selection_routing_workloads('hackathon-small')

    def test_the_observation_census_accepts_rancher_webhook_and_still_reports_anything_else(self):
        """Found live (chain-45256486141, attempt 12): Rancher installs its own webhook Deployment into cattle-system, which no chart the Kit renders lists."""
        from reference_collectors import reference_kit_workloads
        items = [('Deployment', 'admin', 'admin-hotlist'), ('Deployment', 'admin', 'rancher-webhook'), ('Deployment', 'admin', 'stray')]
        strict = self.census(items, cluster='observ')
        self.assertEqual(strict['owned_count'], 2)
        reviewed = self.census(items + [('Deployment', 'cattle-system', 'rancher-webhook')], cluster='observ', kit_workloads=reference_kit_workloads(REFERENCE, 'observ'))
        self.assertEqual([row['name'] for row in reviewed['owned']], ['rancher-webhook', 'stray'])         # admin/rancher-webhook is another namespace's workload of the same name

    def test_the_reviewed_set_is_exactly_what_the_routing_manifest_creates(self):
        """A workload added to routing.json must be reviewed into the constant, or this fails."""
        from reference_collectors import REFERENCE_ROUTING_WORKLOADS
        manifests = json.loads((Path(__file__).resolve().parents[1] / 'terraform/modules/mosip-applications/routing.json').read_text())
        derived = {(m['kind'], m['metadata']['namespace'], m['metadata']['name']) for m in manifests.values() if m['kind'] in ('Deployment', 'StatefulSet', 'DaemonSet', 'Job')}
        self.assertEqual(set(REFERENCE_ROUTING_WORKLOADS), derived)
        self.assertEqual(derived, {self.ADMIN_PROXY})

    def test_the_release_collector_hands_its_set_to_the_census_and_defaults_to_strict(self):
        import types
        from reference_release import ReleaseCollector
        seen = []
        kube = types.SimpleNamespace(reject_unexpected_workloads=lambda *args: seen.append(args) or {'owned_count': 0, 'owned': [], 'owned_truncated': False,
                                                                                                      'outside_count': 0, 'outside': [], 'outside_truncated': False})
        for given, expected in ((None, frozenset()), (frozenset({self.ADMIN_PROXY}), frozenset({self.ADMIN_PROXY}))):
            collector = ReleaseCollector.__new__(ReleaseCollector)
            collector.kubernetes, collector.path, collector.sha = kube, Path('c.json'), 'h'
            collector.kit_workloads = frozenset() if given is None else frozenset(given)
            collector.contract = {'cluster': 'main', 'cluster_uid': 'u', 'resources': []}
            collector.preflight = lambda: None
            collector.image_comparisons = {}
            collector._verify = lambda statuses: json.dumps({'status': 'verified'}).encode()
            collector.verify()
            self.assertEqual(seen[-1][3], expected)

    def test_the_reference_callers_pass_the_set_and_the_others_do_not(self):
        root = Path(__file__).resolve().parents[1] / 'scripts/operations'
        for name, expected_calls in (('reference_first_run.py', 2), ('esignet_operation.py', 2)):
            text = (root / name).read_text()
            self.assertEqual(text.count('kit_workloads=reference_kit_workloads(self.commands.environment,'), expected_calls, name)
        for name in ('profile_verify.py', 'reference_controller.py'):
            self.assertNotIn('kit_workloads', (root / name).read_text(), name)

"""One-node host ordering and isolation from the eleven-host reference topology."""
import copy
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from profile_cluster import assert_ready_node, bootstrap, node_configuration, verify_inventory

ENV = 'hackathon-small'


def inventory():
    return {'vm_count': 2, 'hosts': {
        ENV + '-main-control-1': {'id': 'i-' + '1' * 17, 'private_ip': '10.30.1.1', 'public_ipv4': False,
                                  'roles': ['control-plane', 'etcd', 'worker'], 'instance_type': 'r6a.2xlarge',
                                  'root_disk_gib': 96, 'data_disks': {}},
        ENV + '-main-support-1': {'id': 'i-' + '2' * 17, 'private_ip': '10.30.1.2', 'public_ipv4': False,
                                  'roles': ['nfs', 'nginx', 'postgresql'], 'instance_type': 't3a.large',
                                  'root_disk_gib': 24, 'data_disks': {
                                      'nfs': {'volume_id': 'vol-' + '3' * 17, 'size_gib': 64, 'encrypted': True, 'retained': True},
                                      'postgres': {'volume_id': 'vol-' + '4' * 17, 'size_gib': 64, 'encrypted': True, 'retained': True}}},
    }}


def nodes():
    return {'items': [{'metadata': {'name': ENV + '-main-control-1',
                                    'labels': {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': ENV + '-sandbox-kit'}},
                       'status': {'addresses': [{'type': 'InternalIP', 'address': '10.30.1.1'}],
                                  'nodeInfo': {'kubeletVersion': 'v1.28.9+rke2r1'},
                                  'conditions': [{'type': 'Ready', 'status': 'True'}]}}]}


class ProfileCluster(unittest.TestCase):
    def test_only_registered_two_host_private_inventory_is_accepted(self):
        inv = inventory()
        self.assertEqual(len(verify_inventory(inv, ENV)), 2)
        config = node_configuration(inv, ENV)
        self.assertEqual(config['tls_sans'], ['10.30.1.1', '10.30.1.2'])
        self.assertEqual(assert_ready_node(inv, ENV, nodes())['nodes_ready'], 1)
        for mutate in (lambda x: x['hosts'].update({'sandboxkit-observ-control-1': x['hosts'][ENV + '-main-control-1']}),
                       lambda x: x['hosts'][ENV + '-main-support-1'].update(public_ipv4='203.0.113.5'),
                       lambda x: x['hosts'][ENV + '-main-control-1'].update(roles=['worker']),
                       lambda x: x['hosts'][ENV + '-main-control-1'].update(instance_type='r7a.2xlarge'),
                       lambda x: x['hosts'][ENV + '-main-support-1']['data_disks']['nfs'].update(retained=False),
                       lambda x: x['hosts'][ENV + '-main-support-1']['data_disks']['nfs'].update(volume_id='vol-' + '4' * 17)):
            bad = copy.deepcopy(inv)
            mutate(bad)
            with self.assertRaises(ValueError):
                verify_inventory(bad, ENV)
        with self.assertRaisesRegex(ValueError, 'not declared'):
            verify_inventory(inv, 'unknown-env')

    def test_bootstrap_stops_at_failure_and_never_touches_observation(self):
        inv = inventory()
        calls = []
        run = lambda name, *rest: calls.append(name)
        result = bootstrap(inv, ENV, run, run, run, lambda name: (calls.append('read'), nodes())[1], run)
        self.assertEqual(calls, [ENV + '-main-control-1', ENV + '-main-support-1',
                                 ENV + '-main-support-1', ENV + '-main-control-1', 'read', ENV + '-main-support-1'])
        self.assertEqual(result['clusters_checked'], ['main'])
        bad = nodes()
        bad['items'][0]['status']['conditions'][0]['status'] = 'False'
        calls.clear()
        with self.assertRaisesRegex(ValueError, 'readiness'):
            bootstrap(inv, ENV, run, run, run, lambda name: bad, run)
        self.assertEqual(calls[-1], ENV + '-main-control-1')


if __name__ == '__main__':
    unittest.main()

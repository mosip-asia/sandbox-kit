"""Full-reference ordering and exact aggregate readiness checks."""
import copy
import re
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
from reference_cluster import repair_observation_nginx, complete_observation, GROUPS, node_configurations, assert_ready_nodes, bootstrap


def inventory():
    hosts = {}
    for group, (count, roles) in GROUPS.items():
        for index in range(1, count + 1):
            number = len(hosts) + 1
            hosts[f'{REFERENCE}-{group}-{index}'] = {'id': 'i-' + format(number, '017x'), 'private_ip': '10.30.1.' + str(number), 'public_ipv4': False, 'roles': sorted(roles)}
    return {'vm_count': 11, 'hosts': hosts}


def nodes(inv, cluster):
    return {'items': [{'metadata': {'name': name, 'labels': {'created-by-sandbox-kit':'true','sandbox-kit-environment':REFERENCE + '-sandbox-kit'}}, 'status': {'addresses': [{'type': 'InternalIP', 'address': config['private_ip']}],
                     'nodeInfo': {'kubeletVersion': 'v1.28.9+rke2r1'}, 'conditions': [{'type': 'Ready', 'status': 'True'}]}}
                     for name, config in node_configurations(inv).items() if config['cluster'] == cluster]}


class ReferenceCluster(unittest.TestCase):
    def test_proxy_repair_touches_only_observation_support(self):
        inv=inventory();calls=[]
        result=repair_observation_nginx(inv,lambda name,host:calls.append(('prepare',name)),
            lambda name:nodes(inv,'observ' if '-observ-' in name else 'main'),
            lambda name,host,cluster:calls.append(('nginx',name,cluster)))
        self.assertEqual(calls,[('prepare',REFERENCE + '-observ-support-1'),('nginx',REFERENCE + '-observ-support-1','observ')])
        self.assertEqual(result['kubernetes_nodes_checked'],9)

    def test_nginx_repair_touches_only_both_support_proxies(self):
        from reference_cluster import repair_nginx
        inv=inventory();calls=[]
        result=repair_nginx(inv,lambda name,host:calls.append(('prepare',name)),
            lambda name:nodes(inv,'observ' if '-observ-' in name else 'main'),
            lambda name,host,cluster:calls.append(('nginx',name,cluster)))
        self.assertEqual(calls,[('prepare',REFERENCE + '-main-support-1'),('nginx',REFERENCE + '-main-support-1','main'),
                                ('prepare',REFERENCE + '-observ-support-1'),('nginx',REFERENCE + '-observ-support-1','observ')])
        self.assertEqual(result['resumed_from'],'nginx')

    def test_inventory_contract_matches_the_existing_source_topology(self):
        source = (KIT/'terraform/environments/rdi-reference/source-topology.example.tfvars').read_text()
        found = {}
        for group, count, roles in re.findall(r'^    ([a-z-]+)\s*= \{ count = ([0-9]+), roles = \[([^\]]+)\]', source, re.MULTILINE):
            found[group] = (int(count), set(re.findall(r'"([a-z-]+)"', roles)))
        self.assertEqual(found, GROUPS)

    def test_exact_topology_and_private_api_sans(self):
        inv = inventory(); configs = node_configurations(inv)
        self.assertEqual(len(configs), 9)
        self.assertEqual(configs[REFERENCE + '-main-control-1']['role'], 'primary')
        self.assertEqual(configs[REFERENCE + '-main-etcd-1']['role'], 'etcd')
        self.assertIn(inv['hosts'][REFERENCE + '-main-support-1']['private_ip'], configs[REFERENCE + '-main-control-1']['tls_sans'])
        inv['hosts'][REFERENCE + '-main-worker-1']['public_ipv4'] = True
        with self.assertRaises(ValueError): node_configurations(inv)

    def test_all_nodes_must_match_and_be_ready(self):
        inv = inventory(); response = nodes(inv, 'main')
        self.assertEqual(assert_ready_nodes(inv, 'main', response)['nodes_ready'], 8)
        for field in ['missing', 'not-ready', 'wrong-version', 'wrong-address']:
            bad = copy.deepcopy(response)
            if field == 'missing': bad['items'].pop()
            elif field == 'not-ready': bad['items'][0]['status']['conditions'][0]['status'] = 'False'
            elif field == 'wrong-version': bad['items'][0]['status']['nodeInfo']['kubeletVersion'] = 'v1.30.0'
            else: bad['items'][0]['status']['addresses'][0]['address'] = '10.30.9.9'
            with self.assertRaises(ValueError): assert_ready_nodes(inv, 'main', bad)

    def test_order_and_fail_closed_without_retry(self):
        inv = inventory(); events = []
        def callback(kind): return lambda name, *args: events.append((kind, name))
        def read(primary):
            events.append(('ready', primary)); return nodes(inv, 'observ' if 'observ' in primary else 'main')
        result = bootstrap(inv, callback('os'), callback('support'), callback('rke2'), callback('token'), read, callback('nginx'))
        self.assertEqual(result['kubernetes_nodes_checked'], 9)
        self.assertLess(events.index(('rke2', REFERENCE + '-main-etcd-3')), events.index(('rke2', REFERENCE + '-main-control-2')))
        self.assertLess(events.index(('ready', REFERENCE + '-main-control-1')), events.index(('nginx', REFERENCE + '-main-support-1')))
        events.clear()
        def fail(name, config):
            events.append(('rke2', name)); raise RuntimeError('fixture failure')
        with self.assertRaises(RuntimeError):
            bootstrap(inv, callback('os'), callback('support'), fail, callback('token'), read, callback('nginx'))
        self.assertEqual([event for event in events if event[0] == 'rke2'], [('rke2', REFERENCE + '-main-control-1')])
        self.assertFalse(any(event[0] in ['token', 'nginx', 'ready'] for event in events))

    def test_observation_recovery_checks_main_and_never_bootstraps_it_again(self):
        inv=inventory();events=[]
        def callback(kind):return lambda name,*args:events.append((kind,name))
        def read(name):
            events.append(('ready',name));return nodes(inv,'observ' if 'observ' in name else 'main')
        result=complete_observation(inv,callback('prepare'),callback('support'),callback('rke2'),read,callback('nginx'))
        self.assertEqual(events[0],('ready',REFERENCE + '-main-control-1'))
        self.assertEqual([n for k,n in events if k=='rke2'],[REFERENCE + '-observ-control-1'])
        self.assertEqual([n for k,n in events if k=='support'],[REFERENCE + '-observ-support-1'])
        self.assertEqual(len([1 for k,n in events if k=='prepare']),3)
        self.assertEqual(result['kubernetes_nodes_checked'],9)
        events.clear()
        def bad_read(name):
            response=nodes(inv,'main');response['items'].pop();return response
        with self.assertRaises(ValueError):
            complete_observation(inv,callback('prepare'),callback('support'),callback('rke2'),bad_read,callback('nginx'))
        self.assertEqual(events,[])
        def fail_nginx(*args):raise RuntimeError('invalid candidate')
        with self.assertRaises(RuntimeError):
            complete_observation(inv,callback('prepare'),callback('support'),callback('rke2'),read,fail_nginx)
        self.assertFalse(any(k in ('support','rke2') for k,n in events))


if __name__ == '__main__': unittest.main()

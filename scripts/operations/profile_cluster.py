"""Exact one-node selection cluster contract and ordered host bootstrap.

Transport, reviewed inventory binding, authenticated SSH and retained secrets
remain the caller's responsibility. This module does not contact AWS or hosts.
"""
import re

from reference_host import private_ipv4

from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import operation_scope
from kit_machines import environment_vms


def verify_inventory(inventory, environment_id):
    scope = operation_scope(environment_id)
    if scope['profile'] == 'rdi-reference':
        raise ValueError('Reference hosts use the full-reference topology')
    groups = environment_vms(scope['profile'], scope['size'])
    if set(groups) != {'main-control', 'main-support'} or any(row['count'] != 1 for row in groups.values()):
        raise ValueError('Selection requires one Main control node and one support host')
    expected = {environment_id + '-' + group + '-1': row for group, row in groups.items()}
    hosts = inventory.get('hosts', {})
    if inventory.get('vm_count') != 2 or set(hosts) != set(expected):
        raise ValueError('Selection inventory differs from the registered two-host layout')
    ids, ips, volume_ids = set(), set(), set()
    for name, host in hosts.items():
        group = expected[name]
        if (host['roles'] != group['roles'] or host['instance_type'] != group['instance_type'] or
                host['root_disk_gib'] != group['root_disk_gib'] or host['public_ipv4'] is not False):
            raise ValueError('Selection shape, roles or private access differ from the registered layout')
        if not re.fullmatch(r'i-[0-9a-f]{17}', host['id']):
            raise ValueError('Concrete EC2 instance identity required')
        ip = private_ipv4(host['private_ip'])
        if host['id'] in ids or ip in ips:
            raise ValueError('Selection hosts require distinct instance IDs and private addresses')
        ids.add(host['id'])
        ips.add(ip)
        if set(host['data_disks']) != set(group['data_disks']):
            raise ValueError('Selection data disks differ from the registered layout')
        for disk_name, disk in host['data_disks'].items():
            declared = group['data_disks'][disk_name]
            if (not re.fullmatch(r'vol-[0-9a-f]{17}', disk['volume_id']) or disk['volume_id'] in volume_ids or
                    disk['size_gib'] != declared['size_gib'] or disk['encrypted'] is not True or disk['retained'] is not True):
                raise ValueError('Selection retained disk identity or size differs from the registered layout')
            volume_ids.add(disk['volume_id'])
    return hosts


def node_configuration(inventory, environment_id):
    hosts = verify_inventory(inventory, environment_id)
    scope = operation_scope(environment_id)
    node = environment_id + '-main-control-1'
    support = environment_id + '-main-support-1'
    config = {
        'account': scope['account'], 'region': scope['region'], 'instance_id': hosts[node]['id'],
        'private_ip': hosts[node]['private_ip'], 'environment': environment_id,
        'cluster': 'main', 'role': 'primary', 'node_name': node,
        'primary_ip': hosts[node]['private_ip'],
        'tls_sans': [hosts[node]['private_ip'], hosts[support]['private_ip']],
    }
    return config


def assert_ready_node(inventory, environment_id, response):
    config = node_configuration(inventory, environment_id)
    items = response.get('items', [])
    if len(items) != 1:
        raise ValueError('One reviewed Kubernetes node must be present')
    node = items[0]
    if node['metadata']['name'] != config['node_name']:
        raise ValueError('Kubernetes node differs from the reviewed host')
    labels = node['metadata'].get('labels', {})
    if (labels.get('created-by-sandbox-kit'), labels.get('sandbox-kit-environment')) != ('true', environment_id + '-sandbox-kit'):
        raise ValueError('Kubernetes node lacks the registered owner labels')
    status = node['status']
    addresses = [row['address'] for row in status['addresses'] if row['type'] == 'InternalIP']
    ready = [row for row in status.get('conditions', []) if row['type'] == 'Ready']
    if (addresses != [config['private_ip']] or status['nodeInfo']['kubeletVersion'] != 'v1.28.9+rke2r1' or
            len(ready) != 1 or ready[0]['status'] != 'True'):
        raise ValueError('Kubernetes node identity, version or readiness differs from the reviewed host')
    return {'cluster': 'main', 'nodes_ready': 1, 'runtime_components_accepted': False}


def bootstrap(inventory, environment_id, install_os, configure_support, invoke_rke2, read_nodes, configure_nginx):
    """Run one reviewed callback sequence; exceptions stop every later step."""
    hosts = verify_inventory(inventory, environment_id)
    node = environment_id + '-main-control-1'
    support = environment_id + '-main-support-1'
    for name in (node, support):
        install_os(name, hosts[name])
    configure_support(support, hosts[support], 'main')
    invoke_rke2(node, node_configuration(inventory, environment_id))
    assert_ready_node(inventory, environment_id, read_nodes(node))
    configure_nginx(support, hosts[support], 'main')
    return {'clusters_checked': ['main'], 'kubernetes_nodes_checked': 1,
            'platform_dependencies_accepted': False, 'runtime_components_accepted': False}

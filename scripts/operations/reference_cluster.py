#!/usr/bin/env python3
"""Ordered full-reference host bootstrap core for the future reviewed runner.

Reuses Kit host adapters and pinned RKE2 settings. Transport, authenticated SSH,
protected token handoff and operation guards remain the caller's responsibility.
No AWS creation, SSH, package fetch or automatic retry occurs in this module.
"""
from pathlib import Path
import re
import sys

from reference_host import private_ipv4, rke2_configuration

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts/implementation'))
from kit_environments import host_name, reference_identity


def _id():
    return reference_identity()['id']

GROUPS = {'main-control': (3, {'control-plane', 'etcd', 'worker'}), 'main-etcd': (3, {'etcd', 'worker'}),
          'main-worker': (2, {'worker'}),
          'main-support': (1, {'nginx', 'nfs', 'postgresql', 'activemq-storage'}),
          'observ-control': (1, {'observ-control-plane', 'observ-etcd', 'observ-worker'}),
          'observ-support': (1, {'observ-nginx', 'observ-nfs'})}


def verify_inventory(inventory):
    hosts = inventory['hosts']
    expected = {f'{_id()}-{group}-{index}' for group, (count, _) in GROUPS.items() for index in range(1, count + 1)}
    if set(hosts) != expected or inventory['vm_count'] != 11:
        raise ValueError('Only the reviewed full-reference topology is supported')
    ids, addresses = set(), set()
    for name, host in hosts.items():
        group = name.removeprefix(_id() + '-').rsplit('-', 1)[0]
        if set(host['roles']) != GROUPS[group][1] or host['public_ipv4'] is not False:
            raise ValueError('Reference roles/private access differ from the topology')
        if not re.fullmatch('i-[0-9a-f]{17}', host['id']):
            raise ValueError('Concrete EC2 identity required')
        address = private_ipv4(host['private_ip'])
        if host['id'] in ids or address in addresses:
            raise ValueError('Reference hosts require distinct identities and private addresses')
        ids.add(host['id']); addresses.add(address)
    return hosts


def node_configurations(inventory):
    hosts = verify_inventory(inventory)
    configurations = {}
    for cluster in ['main', 'observ']:
        primary = host_name(_id(), cluster, 'control')
        controls = [name for name in hosts if name.startswith(_id() + '-' + cluster + '-control-')]
        sans = [hosts[name]['private_ip'] for name in sorted(controls)] + [hosts[host_name(_id(), cluster, 'support')]['private_ip']]
        for name, host in hosts.items():
            if not name.startswith(_id() + '-' + cluster + '-') or '-support-' in name:
                continue
            group = name.removeprefix(_id() + '-' + cluster + '-').rsplit('-', 1)[0]
            role = 'primary' if name == primary else {'control': 'control', 'etcd': 'etcd', 'worker': 'worker'}[group]
            ref = reference_identity()
            config = {'account': ref['account'], 'region': ref['region'], 'instance_id': host['id'],
                      'private_ip': host['private_ip'], 'environment': ref['id'], 'cluster': cluster,
                      'role': role, 'node_name': name, 'primary_ip': hosts[primary]['private_ip'], 'tls_sans': sans}
            rke2_configuration(config, '0' * 64)  # Pure preflight; never a deployment token.
            configurations[name] = config
    return configurations


def assert_ready_nodes(inventory, cluster, response):
    configs = node_configurations(inventory)
    expected = {name: config for name, config in configs.items() if config['cluster'] == cluster}
    if not expected or len(response['items']) != len(expected):
        raise ValueError('Cluster node inventory differs from the reviewed topology')
    seen = set()
    for node in response['items']:
        name = node['metadata']['name']
        if name not in expected or name in seen:
            raise ValueError('Unknown or duplicate Kubernetes node')
        seen.add(name)
        labels = node['metadata'].get('labels', {})
        if labels.get('created-by-sandbox-kit') != 'true' or labels.get('sandbox-kit-environment') != reference_identity()['label']:
            raise ValueError('Kubernetes node lacks its reviewed environment owner')
        status = node['status']
        addresses = [a['address'] for a in status['addresses'] if a['type'] == 'InternalIP']
        if addresses != [expected[name]['private_ip']] or status['nodeInfo']['kubeletVersion'] != 'v1.28.9+rke2r1':
            raise ValueError('Kubernetes node identity/version differs from the host review')
        ready = [c for c in status.get('conditions', []) if c['type'] == 'Ready']
        if len(ready) != 1 or ready[0]['status'] != 'True':
            raise ValueError('Every declared Kubernetes node must be Ready')
    return {'cluster': cluster, 'nodes_ready': len(seen), 'runtime_components_accepted': False}


def bootstrap(inventory, install_os, configure_support, invoke_rke2, transfer_token, read_nodes, configure_nginx):
    """One attempt per callback; any exception stops all dependent bootstrap.

    Callers must bind inventory/configuration/artifact bytes to an approved
    execution review and authenticate all hosts before calling this function.
    install_os uses the existing locked OS installer; configure_support uses
    foundation_support or reference_host's OBS NFS adapter. invoke_rke2 calls
    reference_host. Token handoff must remain protected and is never returned.
    """
    hosts = verify_inventory(inventory)
    configs = node_configurations(inventory)
    for name in sorted(hosts):
        install_os(name, hosts[name])
    for cluster in ['main', 'observ']:
        support = host_name(_id(), cluster, 'support')
        configure_support(support, hosts[support], cluster)
        primary = host_name(_id(), cluster, 'control')
        invoke_rke2(primary, configs[primary])
        joins = [name for name, config in configs.items() if config['cluster'] == cluster and name != primary]
        # Establish the dedicated datastore members before additional controls/workers.
        for name in sorted(joins, key=lambda name: ({'etcd': 0, 'control': 1, 'worker': 2}[configs[name]['role']], name)):
            transfer_token(primary, name)
            invoke_rke2(name, configs[name])
        assert_ready_nodes(inventory, cluster, read_nodes(primary))
        configure_nginx(support, hosts[support], cluster)
    return {'clusters_checked': ['main', 'observ'], 'kubernetes_nodes_checked': len(configs),
            'platform_dependencies_accepted': False, 'full_mosip_compatibility_accepted': False}


def complete_observation(inventory, prepare_host, configure_support, invoke_rke2, read_nodes, configure_nginx):
    """Resume the diagnosed Main-NGINX boundary, preserving the Ready Main cluster."""
    hosts = verify_inventory(inventory)
    configs = node_configurations(inventory)
    assert_ready_nodes(inventory, 'main', read_nodes(host_name(_id(), 'main', 'control')))
    for name in (host_name(_id(), 'main', 'support'), host_name(_id(), 'observ', 'support'), host_name(_id(), 'observ', 'control')):
        prepare_host(name, hosts[name])
    main = host_name(_id(), 'main', 'support')
    configure_nginx(main, hosts[main], 'main')
    support = host_name(_id(), 'observ', 'support')
    configure_support(support, hosts[support], 'observ')
    primary = host_name(_id(), 'observ', 'control')
    invoke_rke2(primary, configs[primary])
    assert_ready_nodes(inventory, 'observ', read_nodes(primary))
    configure_nginx(support, hosts[support], 'observ')
    return {'clusters_checked': ['main', 'observ'], 'kubernetes_nodes_checked': len(configs),
            'resumed_from': 'main-nginx', 'platform_dependencies_accepted': False,
            'full_mosip_compatibility_accepted': False}


def repair_observation_nginx(inventory, prepare_host, read_nodes, configure_nginx):
    """Only reload the observation front proxy; never invoke cluster/data bootstrap."""
    hosts=verify_inventory(inventory)
    for cluster in ('main','observ'):
        assert_ready_nodes(inventory,cluster,read_nodes(host_name(_id(),cluster,'control')))
    name=host_name(_id(),'observ','support')
    prepare_host(name,hosts[name])
    configure_nginx(name,hosts[name],'observ')
    return {'clusters_checked':['main','observ'],'kubernetes_nodes_checked':9,
            'resumed_from':'observation-nginx','platform_dependencies_accepted':False,
            'full_mosip_compatibility_accepted':False}


def repair_nginx(inventory, prepare_host, read_nodes, configure_nginx):
    """Redeploy only both support-host front proxies; never invoke OS, data or cluster bootstrap."""
    hosts = verify_inventory(inventory)
    for cluster in ('main', 'observ'):
        assert_ready_nodes(inventory, cluster, read_nodes(host_name(_id(), cluster, 'control')))
    for cluster in ('main', 'observ'):
        name = host_name(_id(), cluster, 'support')
        prepare_host(name, hosts[name])
        configure_nginx(name, hosts[name], cluster)
    return {'clusters_checked': ['main', 'observ'], 'kubernetes_nodes_checked': 9, 'resumed_from': 'nginx',
            'platform_dependencies_accepted': False, 'full_mosip_compatibility_accepted': False}

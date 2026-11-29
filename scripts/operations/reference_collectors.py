"""Read actual Kubernetes snapshots through bounded protected command receipts.

The reviewed kubeconfig hashes, cluster identities, service references, credentials
and original-data expectations are caller inputs. No initialization result is
inferred from a Job's exit status. Semantic SQL/IAM reports must be collected by
their owned verifiers and checked against independent versions before acceptance.
"""
import base64
import hashlib
import json
from pathlib import Path
import re

from reference_runtime import read_bound, next_read_phase

# Workloads the reference profile's census is told about because no chart the Kit renders can list them, one reviewed set per cluster:
#   main    the Kit's own routing manifest (terraform/modules/mosip-applications/routing.json, applied unconditionally by the MOSIP applications module) holds one workload,
#           the admin proxy; the contract's rows are digest-pinned and its image is a tag. Found live (chain-45256486141, attempt 4): reported as unexpected.
#   observ  Rancher installs its own `rancher-webhook` Deployment into `cattle-system` of the Observation cluster. Found live (attempt 12): reported as unexpected owned.
# Callers that are not the reference profile do not pass a set, so their census is unchanged; a test ties the main set to the manifest so a new routing workload has to be
# reviewed here.
REFERENCE_KIT_WORKLOADS = {
    'main': frozenset({('Deployment', 'admin', 'admin-proxy')}),
    'observ': frozenset({('Deployment', 'cattle-system', 'rancher-webhook')}),
}
REFERENCE_ROUTING_WORKLOADS = REFERENCE_KIT_WORKLOADS['main']


WORKLOAD_KINDS = ('Deployment', 'StatefulSet', 'DaemonSet', 'Job')


def selection_routing_workloads(environment):
    """The workloads the Kit's own routing manifests create for a selection profile's optional-group state: read from the tier plan the MOSIP stage applies (`routing_keys`) and from
    the routing manifest those keys name, so the census accepts exactly what the plan applies and nothing else. With the portals group off the plan has no `admin/admin-proxy` and the
    set is empty; with it on, the admin proxy Deployment (not in any chart the contract is built from) is reviewed in. Found live (chain-45760872958): verify matched all 50 contract
    workloads and then failed on `Deployment/admin/admin-proxy`. A routing key the manifest does not hold is refused, never ignored."""
    import kit_environments as ke
    import profile_selection as ps
    declared = ke.environment(environment, ke.load())
    selection = ps.for_environment(declared, ps.load(declared['profile']))
    if 'esignet' in selection['optional_groups']:
        selection = ps.with_groups(selection, ['esignet'], enabled=False)       # the MOSIP stage's plan, as selection_template.applications_plan; routing does not depend on eSignet
    plan = json.loads(ps.tiers_path(declared['profile'], selection).read_bytes())
    manifests = json.loads((Path(__file__).resolve().parents[2] / 'terraform/modules/mosip-applications/routing.json').read_bytes())
    found = set()
    for key in plan.get('routing_keys', []):
        if key not in manifests:
            raise ValueError('A routing object in the tier plan is not in the routing manifest')
        manifest = manifests[key]
        if manifest.get('kind') in WORKLOAD_KINDS:
            found.add((manifest['kind'], manifest['metadata']['namespace'], manifest['metadata']['name']))
    return frozenset(found)


def reference_kit_workloads(environment, cluster):
    """The reviewed workloads the census accepts for this environment and cluster: the reference profile's fixed set; for a selection profile the main cluster's routing workloads
    for its optional-group state (none when the portals group is off); nothing on any other cluster."""
    from kit_environments import operation_scope
    if operation_scope(environment)['profile'] != 'rdi-reference':
        return selection_routing_workloads(environment) if cluster == 'main' else frozenset()
    return REFERENCE_KIT_WORKLOADS.get(cluster, frozenset())


class KubernetesCollector:
    def __init__(self, commands, kubectl, kubeconfigs, main_only=False):
        if set(kubeconfigs) != ({'main'} if main_only else {'main', 'observ'}):
            raise ValueError('Reviewed cluster handoffs differ from the selected topology')
        self.commands, self.kubectl, self.kubeconfigs = commands, str(kubectl), kubeconfigs
        self.sequence = 0

    def call(self, cluster, arguments):
        record = self.kubeconfigs[cluster]
        read_bound(record['path'], record['sha256'])
        self.sequence += 1
        raw = self.commands.invoke(next_read_phase(self.commands, 'collect'),
            [self.kubectl, '--kubeconfig=' + str(Path(record['path']).absolute()), '--request-timeout=30s'] + arguments, timeout=60)
        return raw

    def obj(self, cluster, arguments):
        return json.loads(self.call(cluster, arguments + ['-o', 'json']))

    def reject_unexpected_workloads(self, contract_path, contract_sha256, cluster, kit_workloads=frozenset()):
        """Fail closed on unreviewed workload objects in contract-owned namespaces."""
        raw = read_bound(contract_path, contract_sha256)
        if len(raw) > 1024 * 1024:
            raise ValueError('Bounded reviewed workload contract required')
        contract = json.loads(raw)
        resources = contract.get('resources') if isinstance(contract, dict) else None
        if (not isinstance(resources, list) or not resources or
                contract.get('cluster') != cluster):
            raise ValueError('Complete reviewed workload inventory required')
        namespaces = {row.get('namespace') for row in resources
                      if isinstance(row, dict) and isinstance(row.get('namespace'), str)}
        if not namespaces or len(namespaces) != len({row.get('namespace') for row in resources if isinstance(row, dict)}):
            raise ValueError('Explicit workload namespaces required')
        expected = {(row.get('kind'), row.get('namespace'), row.get('name')) for row in resources
                    if isinstance(row, dict)}
        if len(expected) != len(resources):
            raise ValueError('Distinct reviewed workload identities required')
        expected = expected | set(kit_workloads)          # the caller chose the set for THIS cluster (reference_kit_workloads)
        kinds = ('deployments', 'statefulsets', 'daemonsets', 'jobs')
        object_kinds = {'deployments': 'Deployment', 'statefulsets': 'StatefulSet',
                        'daemonsets': 'DaemonSet', 'jobs': 'Job'}
        owned, outside = [], []
        owned_count = outside_count = 0
        for kind in kinds:
            result = self.obj(cluster, ['get', kind, '--all-namespaces'])
            if (not isinstance(result, dict) or result.get('kind') not in
                    ('List', object_kinds[kind] + 'List') or not isinstance(result.get('items'), list)):
                raise ValueError('Complete workload inventory response required')
            for item in result['items']:
                if not isinstance(item, dict) or item.get('kind') != object_kinds[kind]:
                    raise ValueError('Malformed workload inventory item')
                meta = item.get('metadata', {})
                if not isinstance(meta, dict):
                    raise ValueError('Malformed workload inventory identity')
                namespace, name = meta.get('namespace'), meta.get('name')
                if (not isinstance(namespace, str) or not namespace or
                        not re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}', namespace) or
                        not isinstance(name, str) or not re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}', name)):
                    raise ValueError('Malformed workload inventory identity')
                identity = (item['kind'], namespace, name)
                if identity in expected:
                    continue
                row = {'kind': item['kind'], 'namespace': namespace, 'name': name}
                is_owned = namespace in namespaces
                target = owned if is_owned else outside
                if is_owned:
                    owned_count += 1
                else:
                    outside_count += 1
                if len(target) < 256:
                    target.append(row)
        return {'owned_count': owned_count, 'owned': sorted(owned, key=lambda row: (row['kind'], row['namespace'], row['name'])),
                'owned_truncated': owned_count > len(owned), 'outside_count': outside_count,
                'outside': sorted(outside, key=lambda row: (row['kind'], row['namespace'], row['name'])),
                'outside_truncated': outside_count > len(outside)}

    def credential_fingerprints(self, references):
        if not references:
            raise ValueError('Complete reviewed credential inventory required')
        result = {}
        cache = {}
        for name, ref in references.items():
            if set(ref) != {'cluster', 'namespace', 'secret', 'key'}:
                raise ValueError('Exact cluster/namespace/secret/key required')
            identity = (ref['cluster'], ref['namespace'], ref['secret'])
            if identity not in cache:
                obj = self.obj(identity[0], ['get', 'secret', identity[2], '-n', identity[1]])
                if obj['metadata']['name'] != identity[2] or obj['metadata']['namespace'] != identity[1]:
                    raise ValueError('Collected credential came from a different owner')
                cache[identity] = obj['data']
            raw = base64.b64decode(cache[identity][ref['key']], validate=True)
            if not raw:
                raise ValueError('Retained credential cannot be empty')
            result[name] = hashlib.sha256(raw).hexdigest()
        return result

    def services(self, references):
        result = {}
        for name, ref in references.items():
            obj = self.obj(ref['cluster'], ['get', 'endpoints', ref['service'], '-n', ref['namespace']])
            if obj.get('metadata', {}).get('name') != ref['service'] or obj.get('metadata', {}).get('namespace') != ref['namespace']:
                raise ValueError('Service endpoint report identifies a different owner')
            endpoints = []
            for subset in obj.get('subsets', []):
                if subset.get('notReadyAddresses'):
                    raise ValueError('Dependency service contains unavailable endpoints')
                for address in subset.get('addresses', []):
                    for port in subset.get('ports', []):
                        endpoints.append(address['ip'] + ':' + str(port['port']))
            if not endpoints or len(set(endpoints)) != len(endpoints):
                raise ValueError('Dependency service has missing or duplicate ready endpoints')
            result[name] = {'ready': True, 'endpoints': sorted(endpoints)}
        return result

    def storage(self, expected, probes):
        if set(expected) != {'main', 'observ'} or set(probes) != {'main', 'observ'}:
            raise ValueError('Separate storage expectations and read-only probes required')
        result = {}
        for cluster in ('main', 'observ'):
            config = self.obj(cluster, ['config', 'view', '--minify'])
            if len(config.get('clusters', [])) != 1:
                raise ValueError('Kubeconfig must select one reviewed cluster')
            nodes = self.obj(cluster, ['get', 'nodes'])
            names = sorted(row['metadata']['name'] for row in nodes['items'])
            classes = self.obj(cluster, ['get', 'storageclasses'])
            claims = []
            probe = probes[cluster]
            pod = self.obj(cluster, ['get', 'pod', probe['pod'], '-n', probe['namespace']])
            if pod.get('status', {}).get('phase') != 'Running' or pod.get('metadata', {}).get('namespace') != probe['namespace'] or pod.get('metadata', {}).get('name') != probe['pod']:
                raise ValueError('Original-data reader must be running in its reviewed namespace')
            volumes = {v['name']: v.get('persistentVolumeClaim', {}) for v in pod['spec'].get('volumes', [])}
            containers = pod['spec']['containers']
            if len(containers) != 1:
                raise ValueError('Original-data reader must have exactly one reviewed container')
            mounts = {m['mountPath']: m for m in containers[0].get('volumeMounts', [])}
            for name in expected[cluster]['original_data_sha256']:
                if not re.fullmatch('[a-z0-9-]+', name):
                    raise ValueError('Invalid reviewed probe claim name')
                mount = mounts.get('/' + name, {})
                if mount.get('readOnly') is not True or volumes.get(mount.get('name'), {}).get('claimName') != name:
                    raise ValueError('Proof reader must mount the exact reviewed claim read-only')
                claim = self.obj(cluster, ['get', 'pvc', name, '-n', probe['namespace']])
                volume = self.obj(cluster, ['get', 'pv', claim['spec']['volumeName']])
                binding = volume['spec'].get('claimRef', {})
                if binding.get('uid') != claim['metadata']['uid'] or binding.get('namespace') != probe['namespace'] or binding.get('name') != name:
                    raise ValueError('PV binding does not identify the original reviewed PVC')
                csi = volume['spec']['csi']
                if csi['driver'] != 'nfs.csi.k8s.io':
                    raise ValueError('Original claim is not bound to the reviewed CSI driver')
                raw = self.call(cluster, ['exec', '-n', probe['namespace'], probe['pod'], '--', 'sha256sum', '/' + name + '/proof']).decode()
                digest = raw.split()[0]
                if not re.fullmatch('[0-9a-f]{64}', digest):
                    raise ValueError('Original-data reader did not return a SHA256 digest')
                attrs = csi['volumeAttributes']
                claims.append({'name': name, 'phase': claim['status']['phase'], 'pv_server': attrs['server'],
                               'pv_share': attrs['share'], 'data_sha256': digest})
            result[cluster] = {'context_cluster': config['clusters'][0]['name'], 'nodes': names,
                'storage_classes': [{'name': row['metadata']['name'], 'provisioner': row['provisioner']} for row in classes['items']],
                'claims': claims}
        return result

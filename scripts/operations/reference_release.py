"""Collect exact Kubernetes workload identity, images and current readiness.

This checks the reviewed workload projection after a saved plan. It does not
claim database initialization, IAM semantics, endpoint functionality or Helm
release ownership merely because pods are Ready.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

from reference_collectors import KubernetesCollector
from reference_runtime import read_bound
from pin_manifest_images import canonical_digest


# What the mesh adds to a pod in an injection-enabled namespace, and the only image it may use: the proxy the Kit's mesh configuration pins (build_mesh), by the digest
# retained in the upstream lock (the linux/amd64 manifest, as build_mesh pins it). Anything else added to a pod is a difference. The expectation comes from the reviewed lock, never from what a cluster happens to run.
MESH_PROXY_IMAGE = 'docker.io/istio/proxyv2:1.22.0'
INJECTED_CONTAINERS = {'containers': 'istio-proxy', 'initContainers': 'istio-init'}
UPSTREAM_LOCK = Path(__file__).resolve().parents[2] / 'upstream-lock.json'


def locked_proxy_digest(path=UPSTREAM_LOCK):
    digests = {row.get('linux_amd64_digest') for row in json.loads(Path(path).read_text())['reference_image_manifests'] if row.get('image') == MESH_PROXY_IMAGE}
    if len(digests) != 1 or not re.fullmatch(r'sha256:[0-9a-f]{64}', str(next(iter(digests)))):
        raise ValueError('The upstream lock does not name exactly one mesh proxy image digest')
    return digests.pop().split(':', 1)[1]


class WorkloadPending(ValueError):
    """A valid workload is still converging; its latest object is retained."""
    def __init__(self, message, actual):
        super().__init__(message)
        self.actual = actual


class ReleaseCollector:
    kit_workloads = frozenset()      # the reviewed routing workloads the Kit-owned census accepts; empty (strict) unless the reference profile's caller passes them

    def __init__(self, kubernetes, contract_path, contract_sha256, convergence_seconds=300, evidence_path=None, kit_workloads=frozenset()):
        if type(kubernetes) is not KubernetesCollector:
            raise ValueError('Concrete protected Kubernetes collector required')
        if type(convergence_seconds) is not int or not 60 <= convergence_seconds <= 1800:
            raise ValueError('Bounded workload convergence wait required')
        self.kubernetes, self.convergence_seconds = kubernetes, convergence_seconds
        self.path, self.sha = Path(contract_path).absolute(), contract_sha256
        self.evidence_path = Path(evidence_path) if evidence_path is not None else None
        self.kit_workloads = frozenset(kit_workloads)
        self.image_comparisons = {}
        self.preflight()

    def controller_binding(self):
        rows = [(str(self.path), self.sha)]
        rows.extend((str(Path(row['path']).absolute()), row['sha256']) for row in self.kubernetes.kubeconfigs.values())
        return {'kind': 'kubernetes-workloads', 'kubectl': self.kubernetes.kubectl,
                'kubeconfigs': self.kubernetes.kubeconfigs, 'bound_files': sorted(rows)}

    def preflight(self):
        raw = read_bound(self.path, self.sha)
        if len(raw) > 1024 * 1024:
            raise ValueError('Bounded reviewed workload contract required')
        value = json.loads(raw)
        fields = {'schema_version', 'version', 'cluster', 'cluster_uid', 'resources'}
        if not isinstance(value, dict) or set(value) != fields or value['schema_version'] != 1 or not isinstance(value['version'], str) or not value['version'].strip() or value['cluster'] not in ('main', 'observ') or not isinstance(value['cluster_uid'], str) or not re.fullmatch('[a-zA-Z0-9-]{1,100}', value['cluster_uid']):
            raise ValueError('Independent source version and authenticated cluster UID required')
        resources = value['resources']
        if not isinstance(resources, list) or not 1 <= len(resources) <= 256:
            raise ValueError('Complete bounded workload inventory required')
        identities = set()
        for row in resources:
            allowed = ({'kind', 'namespace', 'name', 'replicas', 'images'},
                       {'kind', 'namespace', 'name', 'replicas', 'images', 'readiness_mode'},
                       {'kind', 'namespace', 'name', 'replicas', 'images', 'owner'},
                       {'kind', 'namespace', 'name', 'replicas', 'images', 'readiness_mode', 'owner'})
            if not isinstance(row, dict) or set(row) not in allowed or row['kind'] not in ('Deployment', 'StatefulSet', 'DaemonSet', 'Job'):
                raise ValueError('Supported exact workload projection required')
            for field in ('namespace', 'name'):
                if not isinstance(row[field], str) or not re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}', row[field]):
                    raise ValueError('Explicit workload names required')
            if 'readiness_mode' in row and (row['readiness_mode'] != 'artemis-standby' or
                    (value['cluster'], row['kind'], row['namespace'], row['name'], row['replicas']) !=
                    ('main', 'StatefulSet', 'activemq', 'activemq-activemq-artemis-slave', 1)):
                raise ValueError('Only the reviewed native Artemis standby may use passive readiness')
            if 'owner' in row:
                owner = row['owner']
                if (not isinstance(owner, dict) or set(owner) != {'kind', 'namespace', 'name'} or
                        owner.get('kind') not in ('Deployment', 'StatefulSet', 'DaemonSet', 'Job') or
                        owner.get('namespace') != row.get('namespace') or
                        not isinstance(owner.get('name'), str) or
                        not re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}', owner['name'])):
                    raise ValueError('Exact reviewed workload owner required')
            identity = (row['kind'], row['namespace'], row['name'])
            if identity in identities or type(row['replicas']) is not int or not 1 <= row['replicas'] <= 1000:
                raise ValueError('Distinct enabled workload inventory required')
            identities.add(identity)
            images = row['images']
            if not isinstance(images, list) or not images or len(set(images)) != len(images) or any(not isinstance(v, str) or not re.fullmatch(r'[a-zA-Z0-9._:/-]+@sha256:[0-9a-f]{64}', v) for v in images):
                raise ValueError('Explicit digest-pinned workload images required')
        for row in self.kubernetes.kubeconfigs.values():
            read_bound(row['path'], row['sha256'])
        self.contract, self.version = value, value['version']

    def observe_workload(self, cluster, expected):
        """Inspect once, separating an invalid contract from a rollout in progress."""
        kind = expected['kind']
        actual = self.kubernetes.obj(cluster, ['get', kind.lower(), expected['name'], '-n', expected['namespace']])
        meta, spec, status = actual.get('metadata', {}), actual.get('spec', {}), actual.get('status', {})
        api = 'batch/v1' if kind == 'Job' else 'apps/v1'
        identity = expected['namespace'] + '/' + expected['name']
        if (actual.get('kind') != kind or actual.get('apiVersion') != api or
                meta.get('name') != expected['name'] or meta.get('namespace') != expected['namespace'] or
                meta.get('deletionTimestamp') is not None):
            raise ValueError('Collected workload identity differs or is being deleted: '+identity)
        if 'owner' in expected:
            owner = expected['owner']
            owner_obj = self.kubernetes.obj(cluster, ['get', owner['kind'].lower(), owner['name'], '-n', owner['namespace']])
            owners = meta.get('ownerReferences')
            if (not isinstance(owners, list) or not any(
                    reference.get('kind') == owner['kind'] and reference.get('name') == owner['name'] and
                    reference.get('uid') == owner_obj.get('metadata', {}).get('uid')
                    for reference in owners if isinstance(reference, dict))):
                raise ValueError('Workload owner differs from reviewed reference: '+identity)
        generation = meta.get('generation')
        if type(generation) is not int or generation < 1:
            raise ValueError('Current workload generation required: '+identity)
        pod = spec.get('template', {}).get('spec', {})
        images = [r.get('image') for r in pod.get('containers', []) + pod.get('initContainers', [])]
        try:
            controller_images_match = bool(images) and {canonical_digest(image) for image in images} == {
                canonical_digest(image) for image in expected['images']}
        except (TypeError, ValueError):
            controller_images_match = False
        n = expected['replicas']
        observed = kind == 'Job' or status.get('observedGeneration', 0) >= generation
        if kind in ('Deployment', 'StatefulSet') and spec.get('replicas', 1) != n:
            raise ValueError('Workload replica target differs from reviewed contract: '+identity)
        if kind == 'Deployment':
            converged = observed and all(status.get(k, 0) == n for k in
                ('replicas', 'updatedReplicas', 'readyReplicas', 'availableReplicas')) and not status.get('unavailableReplicas', 0)
        elif kind == 'StatefulSet':
            passive = expected.get('readiness_mode') == 'artemis-standby'
            counts = ('replicas', 'updatedReplicas') if passive else ('replicas', 'updatedReplicas', 'readyReplicas', 'currentReplicas')
            revision_current = bool(status.get('updateRevision')) if passive else bool(status.get('currentRevision')) and status.get('currentRevision') == status.get('updateRevision')
            converged = observed and all(status.get(k, 0) == n for k in counts) and revision_current
        elif kind == 'DaemonSet':
            converged = observed and all(status.get(k, 0) == n for k in
                ('desiredNumberScheduled', 'currentNumberScheduled', 'updatedNumberScheduled', 'numberReady', 'numberAvailable')) and not status.get('numberUnavailable', 0) and not status.get('numberMisscheduled', 0)
        else:
            conditions = status.get('conditions', [])
            if any(c.get('type') == 'Failed' and c.get('status') == 'True' for c in conditions):
                raise ValueError('Job failed: '+identity)
            if spec.get('completions', 1) != n:
                raise ValueError('Job completion target differs from reviewed contract: '+identity)
            converged = status.get('succeeded', 0) == n and not status.get('active', 0) and any(c.get('type') == 'Complete' and c.get('status') == 'True' for c in conditions)
        if not converged:
            raise WorkloadPending(kind+' has not converged: '+identity, actual)
        try:
            pod_image_report = self.verify_pod_images(cluster, expected, actual)
        except Exception:
            pod_image_report = {'status': 'unavailable', 'difference_count': 0}
        actual['_kit_image_verification'] = {
            'controller_images_match_review': controller_images_match,
            'pod_images': pod_image_report,
        }
        return actual

    def verify_pod_images(self, cluster, expected, actual):
        """Report image differences for Pods owned by the reviewed controller; readiness is checked separately."""
        kind = expected['kind']
        namespace = expected['namespace']
        uid = actual.get('metadata', {}).get('uid')
        if not uid:
            return {'status': 'unavailable', 'difference_count': 0}
        owners = {uid}
        if kind == 'Deployment':
            replicasets = self.kubernetes.obj(cluster, ['get', 'replicasets', '-n', namespace]).get('items', [])
            owners = {r['metadata']['uid'] for r in replicasets
                      if r.get('metadata', {}).get('uid') and any(
                          o.get('uid') == uid and o.get('controller') is True
                          for o in r['metadata'].get('ownerReferences', []))}
        pods = self.kubernetes.obj(cluster, ['get', 'pods', '-n', namespace]).get('items', [])
        pods = [p for p in pods if not p.get('metadata', {}).get('deletionTimestamp') and any(
            o.get('uid') in owners and o.get('controller') is True
            for o in p.get('metadata', {}).get('ownerReferences', []))]
        if not pods:
            return {'status': 'unavailable', 'difference_count': 0}
        differences = []
        injected_pods, injection_enabled = 0, None

        def injected(name, containers, declared, observed):
            """Why an added container is not the reviewed injection, or None when it is."""
            nonlocal injection_enabled
            if name != INJECTED_CONTAINERS[containers]:
                return 'unknown_container'
            if injection_enabled is None:
                try:
                    labels = self.kubernetes.obj(cluster, ['get', 'namespace', namespace]).get('metadata', {}).get('labels') or {}
                except Exception:
                    return 'namespace_unreadable'                     # reported like any other difference; the rest of the comparison stands
                injection_enabled = labels.get('istio-injection') == 'enabled'
            if not injection_enabled:
                return 'namespace_not_injection_enabled'
            digest = locked_proxy_digest()
            image = str(declared.get('image', ''))
            if not image.endswith('@sha256:' + digest):
                return 'image_not_the_locked_mesh_proxy'
            if not re.search(r'sha256:' + digest + r'(?:$|\s)', str(observed.get('imageID', ''))):
                return 'running_image_not_the_locked_mesh_proxy'
            return None

        for pod in pods:
            spec, status = pod.get('spec', {}), pod.get('status', {})
            for containers, statuses in (('containers', 'containerStatuses'), ('initContainers', 'initContainerStatuses')):
                declared = spec.get(containers, [])
                template = actual['spec']['template']['spec'].get(containers, [])
                expected_by_name = {row['name']: canonical_digest(row['image']) for row in template}
                declared_by_name = {row.get('name'): row for row in declared}
                if (len(declared_by_name) != len(declared) or
                        any(name not in declared_by_name or
                            canonical_digest(declared_by_name[name].get('image', '')) != image
                            for name, image in expected_by_name.items())):
                    differences.append({'pod': pod.get('metadata', {}).get('name', ''),
                                        'container_set': containers, 'kind': 'controller_image_difference'})
                observed = status.get(statuses, [])
                running = {row.get('name'): row for row in observed}
                unexplained = []
                for name in sorted(set(declared_by_name) - set(expected_by_name), key=str):
                    reason = injected(name, containers, declared_by_name[name], running.get(name, {}))
                    if reason is None:
                        injected_pods += containers == 'containers'
                    else:
                        unexplained.append({'name': name, 'image': declared_by_name[name].get('image', ''), 'reason': reason})
                if unexplained:
                    differences.append({'pod': pod.get('metadata', {}).get('name', ''),
                                        'container_set': containers, 'kind': 'additional_pod_containers',
                                        'count': len(unexplained), 'containers': unexplained})
                by_name = {row.get('name'): row for row in observed}
                if len(by_name) != len(observed) or set(by_name) != {row.get('name') for row in declared}:
                    differences.append({'pod': pod.get('metadata', {}).get('name', ''),
                                        'container_set': containers, 'kind': 'container_status_unavailable'})
                    continue
                for container in declared:
                    image_id = by_name[container['name']].get('imageID', '')
                    match = re.search(r'sha256:([0-9a-f]{64})(?:$|\s)', image_id)
                    if not match:
                        differences.append({'pod': pod.get('metadata', {}).get('name', ''),
                                            'container_set': containers, 'kind': 'image_id_unavailable'})
                        continue
                    if container['name'] in expected_by_name:
                        if container['image'].rsplit('@sha256:', 1)[-1] != match.group(1):
                            differences.append({'pod': pod.get('metadata', {}).get('name', ''),
                                                'container': container['name'], 'kind': 'image_id_difference'})
                        if canonical_digest(container.get('image', '')) not in {
                                canonical_digest(image) for image in expected['images']}:
                            differences.append({'pod': pod.get('metadata', {}).get('name', ''),
                                                'container': container['name'], 'kind': 'reviewed_image_difference'})
        return {'status': 'different' if differences else 'match', 'difference_count': len(differences),
                'differences': differences, **({'reviewed_mesh_injected_pods': injected_pods} if injected_pods else {})}

    def pod_summary(self, cluster, expected, actual):
        """Store bounded details and logs in the protected command ledger."""
        selector = actual.get('spec', {}).get('selector', {}).get('matchLabels', {})
        if not selector:
            return ' pods=<selector unavailable>'
        label_selector = ','.join(key + '=' + value for key, value in sorted(selector.items()))
        try:
            pods = self.kubernetes.obj(cluster, ['get', 'pods', '-n', expected['namespace'], '-l', label_selector]).get('items', [])
            summaries = []
            for pod in pods[:3]:
                name = pod.get('metadata', {}).get('name', '')
                if not re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}', name):
                    continue
                status = pod.get('status', {})
                containers = status.get('containerStatuses', []) + status.get('initContainerStatuses', [])
                bad = [c for c in containers if c.get('ready') is not True and
                       re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}', c.get('name', ''))]
                summaries.append(name+':'+str(status.get('phase'))+':'+','.join(c['name'] for c in bad))
                try:
                    self.kubernetes.call(cluster, ['get', 'events', '-n', expected['namespace'], '--field-selector',
                        'involvedObject.kind=Pod,involvedObject.name='+name, '--sort-by=.lastTimestamp'])
                except Exception:
                    pass
                for container in bad[:3]:
                    for previous in (False, True):
                        args = ['logs', '-n', expected['namespace'], name, '-c', container['name'], '--tail=200', '--limit-bytes=65536']
                        if previous: args.append('--previous')
                        try: self.kubernetes.call(cluster, args)
                        except Exception: pass
            return ' pods='+(','.join(summaries) or '<none>')
        except Exception:
            return ' pods=<unavailable>'

    def verify(self):
        self.preflight()
        self.image_comparisons = {}
        resources = list(self.contract['resources'])
        statuses = {(r['kind'], r['namespace'], r['name']): 'not_checked' for r in resources}
        unexpected = {'owned_count': 0, 'owned': [], 'owned_truncated': False,
                      'outside_count': 0, 'outside': [], 'outside_truncated': False}
        census_error = None
        try:
            unexpected = self.kubernetes.reject_unexpected_workloads(
                self.path, self.sha, self.contract['cluster'], self.kit_workloads)
        except Exception as error:
            census_error = error
        try:
            result = self._verify(statuses)
            if census_error is not None:
                raise census_error
            if unexpected['owned_count']:
                outcome = 'unexpected_workloads'
                raise ValueError('Unexpected workloads in Kit-owned namespaces: ' + ', '.join(
                    row['kind'] + '/' + row['namespace'] + '/' + row['name'] for row in unexpected['owned']))
            outcome = 'verified'
            report = json.loads(result)
            report['unexpected_workloads'] = unexpected
            report['unexpected_workloads_outcome'] = ('outside_reported' if unexpected['outside_count'] else 'clear')
            return json.dumps(report, sort_keys=True).encode()
        finally:
            if getattr(self, 'evidence_path', None) is not None:
                rows = [{'kind': k, 'namespace': n, 'name': name, 'status': state}
                        for (k, n, name), state in statuses.items()]
                report = {'status': locals().get('outcome', 'failed'), 'expected_count': len(rows),
                          'matched_count': sum(row['status'] == 'matched' for row in rows), 'workloads': rows,
                          'image_comparisons': [dict(identity={'kind': k, 'namespace': n, 'name': name}, **value)
                                                for (k, n, name), value in sorted(self.image_comparisons.items())],
                          'contract_sha256': self.sha, 'runtime_accepted': False,
                          'unexpected_workloads': unexpected,
                          'unexpected_workloads_outcome': ('failed' if census_error is not None or unexpected['owned_count']
                                                           else 'outside_reported' if unexpected['outside_count'] else 'clear')}
                if census_error is not None:
                    report['unexpected_workloads_error'] = str(census_error)
                fd = os.open(self.evidence_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, 'w') as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    json.dump(report, stream, indent=2)
                    stream.write('\n')
                print(json.dumps(report, sort_keys=True), file=sys.stderr, flush=True)

    def _verify(self, statuses):
        cluster = self.contract['cluster']
        namespace = self.kubernetes.obj(cluster, ['get', 'namespace', 'kube-system'])
        if namespace.get('metadata', {}).get('name') != 'kube-system' or namespace.get('metadata', {}).get('uid') != self.contract['cluster_uid']:
            raise ValueError('Kubernetes API identifies a different reviewed cluster')
        resources = list(self.contract['resources'])
        pending = list(resources)
        checked, diagnostics, fatal = {}, {}, []
        deadline = time.monotonic() + self.convergence_seconds
        while pending:
            remaining = []
            for expected in pending:
                identity = (expected['kind'], expected['namespace'], expected['name'])
                try:
                    actual = self.observe_workload(cluster, expected)
                    if expected.get('readiness_mode') == 'artemis-standby':
                        self.verify_artemis_standby(cluster, actual)
                    image_comparison = actual.get('_kit_image_verification', {'status': 'unavailable'})
                    self.image_comparisons[identity] = image_comparison
                    checked[identity] = {'kind': expected['kind'], 'namespace': expected['namespace'], 'name': expected['name'],
                                         'image_comparison': image_comparison,
                                         **({'readiness_mode': expected['readiness_mode']} if 'readiness_mode' in expected else {})}
                    statuses[identity] = 'matched'
                except WorkloadPending as error:
                    statuses[identity] = 'pending'
                    if identity not in diagnostics:
                        diagnostics[identity] = ' (' + str(error) + ')' + self.pod_summary(cluster, expected, error.actual)
                    remaining.append(expected)
                except ValueError as error:
                    statuses[identity] = 'failed'
                    if identity not in diagnostics:
                        try:
                            actual = self.kubernetes.obj(cluster, ['get', expected['kind'].lower(), expected['name'], '-n', expected['namespace']])
                            diagnostics[identity] = self.pod_summary(cluster, expected, actual)
                        except Exception:
                            diagnostics[identity] = ' pods=<unavailable>'
                    fatal.append(str(error)+diagnostics[identity])
                except Exception:
                    statuses[identity] = 'failed'
                    raise
            if fatal:
                raise ValueError('Workload verification failed: '+'; '.join(fatal +
                    [row['kind']+' pending: '+row['namespace']+'/'+row['name']+diagnostics.get((row['kind'], row['namespace'], row['name']), '') for row in remaining]))
            if not remaining:
                if len(pending) != len(resources):
                    # A workload checked early may have regressed while the
                    # others recovered. Require a fresh all-workload pass.
                    pending, checked = list(resources), {}
                    statuses.update({key: 'not_checked' for key in statuses})
                    continue
                break
            if time.monotonic() >= deadline:
                raise ValueError('Workloads did not converge: '+'; '.join(
                    row['kind']+' '+row['namespace']+'/'+row['name']+diagnostics.get((row['kind'], row['namespace'], row['name']), '') for row in remaining))
            pending = remaining
            time.sleep(5)
        return json.dumps({'status': 'verified', 'applied_version': self.version,
                           'contract_sha256': self.sha, 'workloads': list(checked.values()),
                           'database_iam_or_functional_acceptance': False}, sort_keys=True).encode()

    def verify_artemis_standby(self, cluster, actual):
        """Positive startup and backup-role evidence; never waive arbitrary unready Pods."""
        namespace = 'activemq'
        if actual['status'].get('readyReplicas', 0) != 0:
            raise ValueError('Passive broker unexpectedly advertises active readiness')
        selector = actual['spec']['selector']['matchLabels']
        pods = self.kubernetes.obj(cluster, ['get', 'pods', '-n', namespace, '-l',
            ','.join(key + '=' + value for key, value in sorted(selector.items()))])['items']
        if len(pods) != 1:
            raise ValueError('Exactly one reviewed standby Pod required')
        pod = pods[0]; meta = pod['metadata']; status = pod.get('status', {})
        owners = meta.get('ownerReferences', [])
        if meta.get('labels', {}).get('controller-revision-hash') != actual['status']['updateRevision']:
            raise ValueError('Standby Pod belongs to an older template')
        if meta.get('deletionTimestamp') or not any(o.get('kind') == 'StatefulSet' and o.get('uid') == actual['metadata'].get('uid') for o in owners):
            raise ValueError('Standby Pod ownership changed')
        containers = pod['spec']['containers']; states = status.get('containerStatuses', [])
        if (status.get('phase') != 'Running' or len(containers) != 1 or len(states) != 1 or
                states[0].get('started') is not True or states[0].get('ready') is not False or
                'running' not in states[0].get('state', {}) or
                containers[0].get('startupProbe', {}).get('httpGet', {}).get('port') != 'http' or
                containers[0].get('readinessProbe', {}).get('exec', {}).get('command') != ['/bin/netcat', '-z', 'localhost', '61616']):
            raise ValueError('Standby process has not passed management startup or passive readiness')
        image_matches = canonical_digest(containers[0]['image']) == canonical_digest(actual['spec']['template']['spec']['containers'][0]['image'])
        image_verification = actual.setdefault('_kit_image_verification', {})
        image_verification['pod_images'] = {'status': 'match' if image_matches else 'different',
                                            'difference_count': 0 if image_matches else 1,
                                            'differences': [] if image_matches else [{'kind': 'controller_image_difference'}]}
        primary = self.kubernetes.obj(cluster, ['get', 'statefulset', 'activemq-activemq-artemis-master', '-n', namespace])
        if primary.get('status', {}).get('readyReplicas') != 1:
            raise ValueError('The active primary is not ready')
        logs = self.kubernetes.call(cluster, ['logs', meta['name'], '-n', namespace, '--tail=100'])
        if b'waiting for primary to fail before activating' not in logs:
            raise ValueError('Actual broker backup role was not observed')

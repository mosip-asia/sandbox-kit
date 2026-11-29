#!/usr/bin/env python3
"""Helm post-renderer: replace every Pod image with its locked Linux digest.

Unknown or conflicting images deny the entire render before emitting manifests.
This does not authorize deployment or replace source/configuration/group checks.
Linux runtime requires the already collected python3-yaml package. The explicit
Ruby parser option exists only for offline workstation verification.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import sys

RESIDENT_OVERLAY = 'mosip.iam.base.url=\nmosip.iam.authorization_endpoint=\n'
MONITORING_CRDS = (
    'alertmanagerconfigs.monitoring.coreos.com', 'alertmanagers.monitoring.coreos.com',
    'podmonitors.monitoring.coreos.com', 'probes.monitoring.coreos.com',
    'prometheuses.monitoring.coreos.com', 'prometheusrules.monitoring.coreos.com',
    'servicemonitors.monitoring.coreos.com', 'thanosrulers.monitoring.coreos.com',
)


def ownership_labels(environment):
    if (not isinstance(environment, str)
            or not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', environment) or environment == 'shared'):
        raise ValueError('Invalid environment ownership identity')
    return {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': environment + '-sandbox-kit'}


def prepare_monitoring_crds(documents, environment):
    """Restore the locked chart's intended readiness check in its existing Job."""
    labels = ownership_labels(environment)
    jobs = [d for d in documents if d.get('kind') == 'Job'
            and d['metadata'].get('name') == 'rancher-monitoring-crd-create'
            and d['metadata'].get('namespace') == 'cattle-monitoring-system']
    if len(jobs) != 1:
        raise ValueError('The locked monitoring CRD bootstrap Job is missing or duplicated')
    containers = jobs[0]['spec']['template']['spec']['containers']
    if len(containers) != 1 or containers[0].get('name') != 'create-crds':
        raise ValueError('Unexpected monitoring CRD bootstrap containers')
    command = containers[0].get('command', [])
    if (len(command) != 3 or command[:2] != ['/bin/sh', '-c']
            or 'kubectl replace -Rf /etc/crd || kubectl create -Rf /etc/crd' not in command[2]):
        raise ValueError('Monitoring CRD bootstrap differs from the locked recipe')
    roles = [d for d in documents if d.get('kind') == 'ClusterRole'
             and d['metadata'].get('name') == 'rancher-monitoring-crd-manager']
    rules = [r for d in roles for r in d['rules']
             if r.get('apiGroups') == ['apiextensions.k8s.io'] and r.get('resources') == ['customresourcedefinitions']]
    if len(roles) != 1 or len(rules) != 1 or not {'get', 'patch', 'list'}.issubset(rules[0]['verbs']):
        raise ValueError('Unexpected monitoring CRD bootstrap RBAC')
    # kubectl wait needs watch; the locked chart only grants get/list for reads.
    if 'watch' not in rules[0]['verbs']:
        rules[0]['verbs'].append('watch')
    targets = ' '.join('crd/' + name for name in MONITORING_CRDS)
    wait = 'kubectl --request-timeout=30s wait --for=condition=Established --timeout=300s ' + targets
    label = 'kubectl --request-timeout=30s label ' + targets + ' ' + ' '.join(k + '=' + v for k, v in labels.items())
    if wait in command[2] and label not in command[2]:
        raise ValueError('Monitoring CRD bootstrap is bound to a different owner')
    if wait not in command[2]:
        command[2] = 'set -eu\n' + command[2] + '\n' + wait + '\n' + label + '\n'
    return 1


def mark_ownership(documents, environment):
    labels = ownership_labels(environment)

    def mark(metadata):
        existing = metadata.get('labels')
        if existing is None:
            existing = metadata['labels'] = {}
        if not isinstance(existing, dict):
            raise ValueError('Resource labels must be a mapping')
        if any(key in existing and existing[key] != value for key, value in labels.items()):
            raise ValueError('Rendered resource belongs to a different owner')
        existing.update(labels)

    count = 0
    for doc in documents:
        if doc.get('kind') == 'List':
            count += mark_ownership(doc.get('items', []), environment)
            continue
        mark(doc.setdefault('metadata', {}))
        count += 1
        if doc.get('kind') == 'CronJob':
            job = doc['spec']['jobTemplate']
            mark(job.setdefault('metadata', {}))
            mark(job['spec']['template'].setdefault('metadata', {}))
        elif doc.get('kind') in ['Deployment', 'DaemonSet', 'StatefulSet', 'ReplicaSet', 'ReplicationController', 'Job']:
            mark(doc['spec']['template'].setdefault('metadata', {}))
        elif doc.get('kind') == 'PodTemplate':
            mark(doc['template'].setdefault('metadata', {}))
        elif doc.get('apiVersion', '').startswith('monitoring.coreos.com/') and doc.get('kind') in ['Prometheus', 'Alertmanager', 'ThanosRuler']:
            mark(doc['spec'].setdefault('podMetadata', {}))
    return count


def image_mapping(lock):
    mapping = {}
    for row in lock['reference_image_manifests'] + lock['foundation_vendor_image_manifests']:
        if row.get('status') != 'manifest_resolved':
            raise ValueError('Unresolved locked image')
        digest = row.get('linux_amd64_digest', '')
        if not re.fullmatch('sha256:[0-9a-f]{64}', digest):
            raise ValueError('Missing exact Linux AMD64 image digest')
        target = row['registry'] + '/' + row['repository'] + '@' + digest
        # pin_images canonicalizes a rendered tag@digest locator, so the lock's
        # own tag@digest image must also be reachable in that canonical form.
        aliases = [row['image'], canonical_digest(row['image']), target]
        if row.get('tag_or_digest') and not row['tag_or_digest'].startswith('sha256:'):
            aliases.append(row['registry'] + '/' + row['repository'] + ':' + row['tag_or_digest'])
        for source in aliases:
            if source in mapping and mapping[source] != target:
                raise ValueError('Conflicting image lock entries')
            mapping[source] = target
    return mapping


def canonical_digest(image):
    """Normalize a valid tagged digest locator emitted by operator image structs."""
    if '@sha256:' not in image:
        return image
    name, digest = image.rsplit('@', 1)
    prefix, leaf = name.rsplit('/', 1)
    return prefix + '/' + leaf.split(':', 1)[0] + '@' + digest


def operator_image_fields(documents):
    for doc in documents:
        if doc.get('kind') == 'List':
            yield from operator_image_fields(doc.get('items', []))
            continue
        api = doc.get('apiVersion', '')
        spec = doc.get('spec', {})
        if api.startswith('monitoring.coreos.com/') and doc.get('kind') in ['Prometheus', 'Alertmanager', 'ThanosRuler']:
            if not spec.get('image'):
                raise ValueError('Operator resource must select an explicit image')
            yield spec, 'image', 'scalar'
            if spec.get('thanos'):
                if not spec['thanos'].get('image'):
                    raise ValueError('Enabled Thanos requires an explicit locked image')
                yield spec['thanos'], 'image', 'scalar'
        if api.startswith('logging.banzaicloud.io/') and doc.get('kind') == 'Logging':
            for component in ['fluentbit', 'fluentd', 'syslogNG']:
                if component not in spec:
                    continue
                config = spec[component]
                if not config.get('image'):
                    raise ValueError('Logging component requires an explicit image')
                yield config, 'image', 'tuple'
                if component == 'fluentd':
                    if not config.get('configReloaderImage'):
                        raise ValueError('Logging reloader requires an explicit image')
                    yield config, 'configReloaderImage', 'tuple'
        if doc.get('kind') == 'Deployment':
            for container in spec.get('template', {}).get('spec', {}).get('containers', []):
                for index, argument in enumerate(container.get('args', [])):
                    if argument.startswith('--prometheus-config-reloader='):
                        yield container['args'], index, 'argument'


def operator_reference(owner, key, form):
    if form == 'tuple':
        value = owner[key]
        return value['repository'] + ':' + value['tag']
    if form == 'argument':
        return owner[key].split('=', 1)[1]
    return owner[key]


def pin_operator_images(documents, lock):
    mapping = image_mapping(lock)
    count = 0
    for owner, key, form in operator_image_fields(documents):
        original = operator_reference(owner, key, form)
        target = mapping.get(original) or mapping.get(canonical_digest(original))
        if target is None:
            raise ValueError('Operator-selected image absent from exact lock')
        if form == 'tuple':
            # The operator builds repository + ':' + tag. A tag@digest is a
            # valid immutable container reference, retaining that existing API.
            repository, digest = target.rsplit('@', 1)
            owner[key]['repository'] = repository
            owner[key]['tag'] = owner[key]['tag'].split('@', 1)[0] + '@' + digest
        elif form == 'argument':
            owner[key] = owner[key].split('=', 1)[0] + '=' + target
        else:
            owner[key] = target
        count += 1
    return count


def pin_images(documents, lock):
    mapping = image_mapping(lock)
    count = 0

    def walk(value):
        nonlocal count
        if isinstance(value, dict):
            for key, item in value.items():
                if key in ['containers', 'initContainers', 'ephemeralContainers'] and isinstance(item, list):
                    for container in item:
                        image = container.get('image')
                        if isinstance(image, str): image = canonical_digest(image)
                        if image not in mapping:
                            raise ValueError('Rendered image absent from exact lock')
                        container['image'] = mapping[image]
                        count += 1
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
    walk(documents)
    return count


def remove_unused_config_volume(documents, pod, container):
    """Native exclusion data uses a ConfigMap, not the chart's empty static NFS PV.

    The pinned chart emits this pair whenever any native composite exists, even
    when localRepo is disabled. Refuse to remove a configured NFS owner. No chart
    bytes change and no live resource is deleted by this preparation function.
    """
    mounts = [m for m in container.get('volumeMounts', []) if m.get('mountPath') == '/var/lib/config_repo']
    if not mounts:
        return []
    if len(mounts) != 1:
        raise ValueError('Unexpected Config Server native repository mounts')
    name = mounts[0]['name']
    volumes = [v for v in pod.get('volumes', []) if v.get('name') == name]
    if len(volumes) != 1 or volumes[0].get('persistentVolumeClaim') != {'claimName': 'config-server'}:
        raise ValueError('Unexpected Config Server native volume owner')
    selected = [d for d in documents if d.get('kind') in ['PersistentVolume', 'PersistentVolumeClaim'] and d.get('metadata', {}).get('name') == 'config-server']
    pvs = [d for d in selected if d['kind'] == 'PersistentVolume']
    claims = [d for d in selected if d['kind'] == 'PersistentVolumeClaim']
    if len(pvs) != 1 or len(claims) != 1 or claims[0]['metadata'].get('namespace') != 'config-server':
        raise ValueError('Native volume requires the exact pinned static PV/PVC pair')
    nfs = pvs[0].get('spec', {}).get('nfs')
    if not isinstance(nfs, dict) or set(nfs) != {'server', 'path'} or any(value not in [None, ''] for value in nfs.values()):
        raise ValueError('Configured NFS data cannot be removed by the native overlay adaptation')
    container['volumeMounts'] = [m for m in container.get('volumeMounts', []) if m['name'] != name]
    pod['volumes'] = [v for v in pod.get('volumes', []) if v['name'] != name]
    return selected


def prepare_bootstrap(documents, lock, launcher):
    """Inject exact checkout commands; no source code or Kubernetes API is executed."""
    sources = {row['purpose']: row for row in lock['resolved_config_data_sources']}
    if 'esignet-schema:mosip_esignet' in sources:
        sources['schema:mosip_esignet'] = sources['esignet-schema:mosip_esignet']
    configmaps = {doc['metadata']['name']: doc.get('data', {}) for doc in documents if doc.get('kind') == 'ConfigMap'}
    injected = 0
    additions = []
    removed_volumes = []
    for doc in documents:
        if doc.get('kind') == 'ConfigMap':
            # Exact unused shared integration entries. No chart package is edited.
            removed = {'artifactory-share': 'esignet_wrapper_url_env',
                       'onboarder-namespace-partner-onboarder': 'ns_esignet'}
            key = removed.get(doc['metadata']['name'])
            from esignet_contract import scope
            if key and not scope(lock):
                doc.get('data', {}).pop(key, None)
        if doc.get('kind') == 'Deployment':
            pod = doc['spec']['template']['spec']
            for container in pod['containers']:
                if '/kernel-config-server@' not in container['image']:
                    continue
                removed_volumes.extend(remove_unused_config_volume(documents, pod, container))
                name = 'kit-resident-config'
                data = {'resident-default.properties': RESIDENT_OVERLAY}
                existing = configmaps.get(name)
                if existing is not None and existing != data:
                    raise ValueError('Resident overlay ConfigMap collides with another resource')
                if existing is None:
                    additions.append({'apiVersion': 'v1', 'kind': 'ConfigMap',
                                      'metadata': {'name': name, 'namespace': doc['metadata'].get('namespace', 'config-server')},
                                      'data': data})
                    configmaps[name] = data
                pod['volumes'] = [v for v in (pod.get('volumes') or []) if v['name'] != name]
                pod['volumes'].append({'name': name, 'configMap': {'name': name}})
                container['volumeMounts'] = [v for v in (container.get('volumeMounts') or []) if v['name'] != name]
                container['volumeMounts'].append({'name': name, 'mountPath': '/kit-resident-config', 'readOnly': True})
        if doc.get('kind') != 'Job':
            continue
        for container in doc['spec']['template']['spec']['containers']:
            image = container['image']
            if '/postgres-init@' in image:
                mode = 'postgres-init'
                references = [entry['configMapRef']['name'] for entry in container.get('envFrom', []) if 'configMapRef' in entry]
                assert len(references) == 1
                schema = configmaps[references[0]].get('DB_SCRIPTS_DIR')
                if schema is None and doc.get('metadata', {}).get('namespace') == 'esignet' and configmaps[references[0]].get('MOSIP_DB_NAME') == 'mosip_esignet':
                    schema = 'mosip_esignet'
                if schema is None:
                    raise ValueError('Exact schema scripts directory required')
                source = sources['schema:' + schema]
                extra = {'DB_SCRIPTS_DIR': schema}
                if schema == 'mosip_esignet':
                    extra.update(DEFAULT_DB_NAME='postgres', DB_UNAME='esignetuser')
                    if (doc['metadata'].get('namespace') != 'esignet' or
                            doc['metadata'].get('name') != 'db-esignet-init-job' or
                            doc['spec']['template']['metadata'].get('labels', {}).get('sidecar.istio.io/inject') != 'false'):
                        raise ValueError('Exact native eSignet database Job and injection policy required')
                    from esignet_capacity import database_job_resources
                    resources = database_job_resources()
                    if container.get('resources') not in (None, {}, resources):
                        raise ValueError('Native eSignet database resource budget changed')
                    container['resources'] = resources
            elif '/masterdata-loader@' in image:
                mode = 'masterdata-loader'
                source = sources['masterdata-loader']
                extra = {}
            else:
                continue
            extra.update(KIT_SOURCE_REPOSITORY=source['repository'], KIT_SOURCE_COMMIT=source['commit'])
            container['env'] = [entry for entry in (container.get('env') or []) if entry['name'] not in extra]
            container['env'].extend({'name': key, 'value': value} for key, value in extra.items())
            container['command'] = ['/bin/sh', '-c']
            container['args'] = [launcher, 'kit-locked-source', mode, '--execute-reviewed-bootstrap']
            injected += 1
    documents[:] = [doc for doc in documents if doc not in removed_volumes]
    documents.extend(additions)
    return injected


def prepare_esignet_retention(documents, lock):
    """Native charts consume retained Terraform-owned credentials and storage.

    Generated Secrets must not become Helm owners that uninstall can delete.
    SoftHSM's existingClaim interface already suppresses its native PVC.
    """
    from esignet_contract import scope
    if not scope(lock):
        return
    database_jobs = [doc for doc in documents if doc.get('kind') == 'Job' and
                     doc.get('metadata', {}).get('namespace') == 'esignet' and
                     doc['metadata'].get('name') == 'db-esignet-init-job']
    retained_database_secrets = []
    if database_jobs:
        if len(database_jobs) != 1:
            raise ValueError('One native eSignet database Job required')
        containers = database_jobs[0]['spec']['template']['spec']['containers']
        if (len(containers) != 1 or containers[0].get('name') != 'postgres-init' or
                '/postgres-init@' not in containers[0].get('image', '')):
            raise ValueError('Native eSignet database container changed')
        refs = [entry.get('valueFrom', {}).get('secretKeyRef') for entry in containers[0].get('env', [])
                if entry.get('name') == 'DBUSER_PWD']
        if refs != [{'name': 'db-common-secrets', 'key': 'db-dbuser-password'}]:
            raise ValueError('Native eSignet database credential reference changed')
        retained_database_secrets = [doc for doc in documents if doc.get('kind') == 'Secret' and
                                    doc.get('metadata', {}).get('namespace') == 'esignet' and
                                    doc['metadata'].get('name') == 'db-common-secrets']
        if len(retained_database_secrets) > 1:
            raise ValueError('Duplicate native eSignet database Secret')
        for secret in retained_database_secrets:
            if (secret.get('type') != 'Opaque' or set(secret.get('data', {})) != {'db-dbuser-password'} or
                    'stringData' in secret):
                raise ValueError('Native eSignet database Secret body changed')
            try:
                value = base64.b64decode(secret['data']['db-dbuser-password'], validate=True)
            except (ValueError, TypeError):
                raise ValueError('Native eSignet database Secret encoding changed') from None
            if not value:
                raise ValueError('Native eSignet database Secret value is empty')
    documents[:] = [doc for doc in documents if not (
        doc.get('kind') == 'Secret' and doc.get('metadata', {}).get('namespace') == 'esignet' and
        doc['metadata'].get('name') == 'softhsm-esignet') and doc not in retained_database_secrets]


def prepare_esignet_namespace(documents, lock):
    from esignet_contract import scope
    if not scope(lock):
        raise ValueError('eSignet namespace preparation requires an enabled artifact lock')
    # Both pinned UI/backend charts emit unconditional ClusterRoleBindings to
    # roles they do not define, ignoring rbac.create. These apps consume config
    # through mounted/env inputs; omit only those exact native bindings.
    for doc in list(documents):
        name = doc.get('metadata', {}).get('name')
        if doc.get('kind') == 'ClusterRoleBinding' and name in ('esignet', 'oidc-ui'):
            expected = 'esignet' if name == 'esignet' else 'oidc-ui-foo'
            if (doc.get('roleRef') != {'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'ClusterRole', 'name': name} or
                    doc.get('subjects') != [{'kind': 'ServiceAccount', 'name': expected, 'namespace': 'esignet'}]):
                raise ValueError('Native eSignet cluster binding changed; require a new RBAC review')
            documents.remove(doc)
    # The native onboarder emits unconditional broad namespace roles. Its only
    # selected module needs get/patch on the pre-created MISP Secret, owned by
    # Terraform instead. Remove only the exact pinned native role bodies.
    prefix = 'esignet-partner-onboarder-'
    verbs = ['create', 'get', 'patch', 'list', 'delete', 'watch']
    for doc in list(documents):
        name = doc.get('metadata', {}).get('name', '')
        if doc.get('kind') == 'Job' and name == prefix+'esignet':
            containers = doc['spec']['template']['spec']['containers']
            if len(containers) != 1 or containers[0].get('name') != name:
                raise ValueError('Native eSignet onboarder Job changed')
            env = containers[0].setdefault('env', [])
            if not any(e.get('name') == 'MODULE' and e.get('value') == 'esignet' for e in env):
                raise ValueError('Native onboarder module differs')
            if any(e.get('name') == 'mosip-api-host' for e in env):
                raise ValueError('Unexpected native eSignet public host override')
            # This pinned image calls eSignet certificates at its external
            # host while other PMS calls use the internal API host.
            env.append({'name': 'mosip-api-host', 'value': 'esignet.' + lock['esignet']['domain']})
        if doc.get('kind') == 'Role' and name in (prefix+'deployment-role', prefix+'secrets-pods-role'):
            rule = {'apiGroups': ['apps'], 'resources': ['deployments'], 'verbs': verbs} if name == prefix+'deployment-role' else {'apiGroups': [''], 'resources': ['secrets', 'pods'], 'verbs': verbs}
            if doc.get('rules') != [rule]:
                raise ValueError('Native onboarder role changed; require an independent RBAC review')
            documents.remove(doc)
        elif doc.get('kind') == 'RoleBinding' and name in (prefix+'deployment-rolebinding', prefix+'secrets-pods-rolebinding'):
            role = name.removesuffix('binding')
            if (doc.get('roleRef') != {'kind': 'Role', 'name': role, 'apiGroup': 'rbac.authorization.k8s.io'} or
                    doc.get('subjects') != [{'kind': 'ServiceAccount', 'name': 'esignet-partner-onboarder', 'namespace': 'esignet'}]):
                raise ValueError('Native onboarder binding changed; require an independent RBAC review')
            documents.remove(doc)
    allowed = {'ConfigMap', 'Secret', 'Service', 'ServiceAccount', 'Deployment', 'StatefulSet',
               'Job', 'Pod', 'PersistentVolumeClaim', 'Role', 'RoleBinding', 'NetworkPolicy',
               'PodDisruptionBudget', 'ServiceMonitor', 'VirtualService'}
    for doc in documents:
        metadata = doc.setdefault('metadata', {})
        if doc.get('kind') not in allowed or metadata.get('namespace') not in (None, 'esignet'):
            raise ValueError('eSignet chart must not own cluster-scoped or other-namespace resources')
        metadata['namespace'] = 'esignet'


def prepare_regproc_router_scope(documents, lock, expected_sha256):
    """Isolate mutable native routers between stages without changing the image."""
    rows = [d for d in documents if d.get('kind') == 'Deployment'
            and re.fullmatch(r'regproc-group[1-7]', d.get('metadata', {}).get('name', ''))]
    if len(rows) != 1 or rows[0]['metadata'].get('namespace') not in (None, 'regproc'):
        raise ValueError('One native grouped registration Deployment required')
    row = rows[0]; pod = row['spec']['template']['spec']; containers = pod['containers']
    if len(containers) != 1 or containers[0]['name'] != row['metadata']['name']:
        raise ValueError('Native grouped registration containers changed')
    container = containers[0]
    group = row['metadata']['name'].removeprefix('regproc-group')
    if not re.fullmatch(r'docker\.io/mosipid/registration-processor-stage-group-' + group + r'@sha256:[0-9a-f]{64}', container['image']):
        raise ValueError('Exact pinned grouped registration image required')
    directory = Path(__file__).with_name('regproc-router-scope')
    record = json.loads((directory / 'build.json').read_bytes())
    source = next(r for r in lock['resolved_config_data_sources'] if r['purpose'] == 'schema:mosip_regprc')
    artifact = (directory / 'router-scope.jar').read_bytes()
    if (source['commit'] != record['upstream_commit'] or expected_sha256 != record['artifact_sha256']
            or hashlib.sha256(artifact).hexdigest() != record['artifact_sha256']
            or hashlib.sha256((directory / 'KitRegprocRouterScope.java').read_bytes()).hexdigest() != record['extension_source_sha256']):
        raise ValueError('Registration router extension differs from its reviewed source/version')
    row['spec']['template'].setdefault('metadata', {}).setdefault('annotations', {})['sandbox-kit.mosip.io/router-scope-sha256'] = record['artifact_sha256']
    name = 'kit-' + row['metadata']['name'] + '-router-scope'
    config = {'apiVersion': 'v1', 'kind': 'ConfigMap',
              'metadata': {'name': name, 'namespace': 'regproc'}, 'binaryData': {'router-scope.jar': base64.b64encode(artifact).decode()}}
    matches = [d for d in documents if d.get('kind') == 'ConfigMap' and d['metadata']['name'] == name]
    if matches and (len(matches) != 1 or matches[0].get('binaryData') != config['binaryData']):
        raise ValueError('Router scope ConfigMap conflicts with another recipe')
    if not matches:
        documents.append(config)
    volume = {'name': 'kit-router-scope', 'configMap': {'name': name}}
    mount = {'name': 'kit-router-scope', 'mountPath': '/home/mosip/additional_jars/000-kit-regproc-router.jar', 'subPath': 'router-scope.jar', 'readOnly': True}
    for owner, field, expected in [(pod, 'volumes', volume), (container, 'volumeMounts', mount)]:
        existing = [v for v in (owner.get(field) or []) if v['name'] == expected['name']]
        if existing and (len(existing) != 1 or existing[0] != expected):
            raise ValueError('Router scope input conflicts with existing configuration')
        if not existing:
            owner[field] = (owner.get(field) or []) + [expected]
    return 1


def prepare_artemis_standby(documents):
    """Keep a passive broker alive using its existing native management health check."""
    rows = [d for d in documents if d.get('kind') == 'StatefulSet'
            and d.get('metadata', {}).get('name') == 'activemq-activemq-artemis-slave']
    if len(rows) != 1:
        raise ValueError('Exact locked ActiveMQ standby StatefulSet required')
    containers = rows[0]['spec']['template']['spec']['containers']
    if len(containers) != 1 or containers[0]['name'] != 'activemq-activemq-artemis':
        raise ValueError('Native standby container changed')
    container = containers[0]
    broker = {'command': ['/bin/netcat', '-z', 'localhost', '61616']}
    management = {'port': 'http'}
    if container.get('readinessProbe', {}).get('exec') != broker or container.get('livenessProbe', {}).get('httpGet') != management:
        raise ValueError('Native standby health recipe changed; review before adapting')
    startup = container['startupProbe']
    if startup.get('exec') == broker:
        del startup['exec']
        startup['httpGet'] = dict(management)
    elif startup.get('httpGet') != management or 'exec' in startup:
        raise ValueError('Unexpected standby startup probe')
    return 1


def prepare_rancher_config(documents, lock):
    """Keep chart ownership while supplying locked native controller settings."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
    from build_rancher_system_inputs import compile_system_inputs
    selected = [d for d in documents if d.get('kind') == 'ConfigMap'
                and d.get('metadata', {}).get('name') == 'rancher-config']
    if len(selected) != 1 or selected[0]['metadata'].get('namespace', 'cattle-system') != 'cattle-system':
        raise ValueError('The pinned Rancher chart ConfigMap is missing or ambiguous')
    selected[0].setdefault('data', {}).update({name: json.dumps(values, sort_keys=True)
        for name, values in compile_system_inputs(lock)['controller_values'].items()})
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lock', type=Path, default=Path(__file__).resolve().parents[2] / 'upstream-lock.json')
    parser.add_argument('--local-ruby-parser', action='store_true')
    parser.add_argument('--locked-bootstrap', action='store_true', help='Inject reviewed source launcher and remove excluded shared integration keys')
    parser.add_argument('--environment', help='Label owned resources and workload templates with the reviewed environment')
    parser.add_argument('--monitoring-crd-readiness', action='store_true', help='Restore the locked monitoring chart CRD readiness check')
    parser.add_argument('--artemis-standby-startup', action='store_true', help='Use native standby management health for startup; preserve broker readiness')
    parser.add_argument('--regproc-router-scope', metavar='SHA256', help='Give each native grouped registration stage an independent Spring router')
    parser.add_argument('--rancher-system-values', action='store_true', help='Supply locked settings in the Rancher-owned ConfigMap')
    parser.add_argument('--esignet-namespace', choices=['esignet'], help='Constrain optional capability charts to their existing-cluster namespace')
    args = parser.parse_args()
    raw = sys.stdin.buffer.read()
    if args.local_ruby_parser:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
        from render_reference_charts import documents
        docs = documents(raw)
    else:
        import yaml
        docs = [doc for doc in yaml.safe_load_all(raw) if doc is not None]
    lock = json.loads(args.lock.read_bytes())
    from esignet_contract import scope
    scope(lock)
    if lock['schema_version'] != 1 or lock['profile'] not in ['rdi-reference', 'hackathon']:
        raise ValueError('Unsupported lock schema or scope')
    if args.rancher_system_values:
        prepare_rancher_config(docs, lock)
    if args.esignet_namespace:
        prepare_esignet_namespace(docs, lock)
    count = pin_images(docs, lock)
    operator_count = pin_operator_images(docs, lock)
    bootstrap_count = 0
    if args.locked_bootstrap:
        launcher = Path(__file__).with_name('locked_source_launcher.sh').read_text()
        bootstrap_count = prepare_bootstrap(docs, lock, launcher)
    prepare_esignet_retention(docs, lock)
    if args.artemis_standby_startup:
        prepare_artemis_standby(docs)
    if args.regproc_router_scope:
        prepare_regproc_router_scope(docs, lock, args.regproc_router_scope)
    prerequisite_count = prepare_monitoring_crds(docs, args.environment) if args.monitoring_crd_readiness else 0
    ownership_count = mark_ownership(docs, args.environment) if args.environment else 0
    # Start in YAML mode: Helm's decoder otherwise treats the leading JSON object
    # as a JSON stream and rejects the next YAML document separator.
    result = ''.join('---\n' + json.dumps(doc, sort_keys=True) + '\n' for doc in docs)
    sys.stdout.write(result)
    print(json.dumps({'containers_pinned': count, 'bootstrap_commands_injected': bootstrap_count,
                      'operator_images_pinned': operator_count,
                      'ownership_resources': ownership_count, 'prerequisite_jobs_patched': prerequisite_count,
                      'deployment_accepted': False}), file=sys.stderr)


if __name__ == '__main__':
    main()

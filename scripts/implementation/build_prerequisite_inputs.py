#!/usr/bin/env python3
"""Compile the pinned Infra prerequisite setup into owned Helm inputs.

Reads source as data, never executes upstream hooks or contacts Kubernetes.
The resulting files remain protected deployment inputs, not acceptance evidence.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from build_kit_values import compile_inputs, validate_configuration
from collect_upstream_charts import INFRA, yaml
from render_reference_charts import documents

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'operations'))
from pin_manifest_images import mark_ownership, pin_images

KIT = Path(__file__).resolve().parents[2]
SOURCE = KIT / 'terraform/upstream/infra-prerequisites'


def source_files(root=SOURCE):
    manifest = json.loads((root / 'source-manifest.json').read_bytes())
    if manifest['commit'] != INFRA:
        raise ValueError('Unexpected prerequisite source revision')
    files = {}
    for name, digest in manifest['files_sha256'].items():
        path = Path(name)
        if path.is_absolute() or '..' in path.parts:
            raise ValueError('Unsafe source path')
        data = (root / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError('Pinned prerequisite source changed: ' + name)
        files[name] = data
    return files


def credentials(path, offline_fixture):
    if path is None:
        if offline_fixture:
            return {}
        raise ValueError('Live prerequisite inputs require protected per-environment credentials')
    if path.stat().st_mode & 0o077:
        raise ValueError('Credential file must not be readable by group or others')
    values = json.loads(path.read_bytes())
    if set(values) != {'grafana_admin_password'} or not isinstance(values['grafana_admin_password'], str) or len(values['grafana_admin_password']) < 32:
        raise ValueError('Supply the reviewed per-environment Grafana credential')
    return values


def image(lock, name):
    matches = [r for r in lock['reference_image_manifests'] if r['image'] == name]
    if len(matches) != 1 or matches[0]['status'] != 'manifest_resolved':
        raise ValueError('Missing exact prerequisite image: ' + name)
    row = matches[0]
    if not re.fullmatch('sha256:[0-9a-f]{64}', row['linux_amd64_digest']):
        raise ValueError('Invalid prerequisite digest')
    return row['registry'] + '/' + row['repository'] + '@' + row['linux_amd64_digest']


# The Istio resource types the releases after the mesh create, as (API group/version, resource). The operator registers them while it installs, and its
# Deployments can be ready before the API serves every one of them.
ISTIO_TYPES = (('networking.istio.io/v1alpha3', 'envoyfilters'), ('networking.istio.io/v1alpha3', 'gateways'),
               ('networking.istio.io/v1beta1', 'gateways'), ('networking.istio.io/v1beta1', 'virtualservices'),
               ('security.istio.io/v1beta1', 'authorizationpolicies'))


def served_checks(types):
    """Wait until API discovery lists every type three times in a row (each control node answers for itself). Needs no extra permission."""
    test = ' && '.join('timeout 15s kubectl get --raw /apis/%s 2>/dev/null | grep -q \'"name": *"%s"\'' % row for row in types)
    return ['attempt=0; streak=0',
            'while [ "$streak" -lt 3 ]; do',
            '  if ' + test + '; then streak=$((streak + 1)); else streak=0; fi',
            '  attempt=$((attempt + 1))',
            '  if [ "$streak" -lt 3 ] && [ "$attempt" -ge 80 ]; then echo "The API does not serve every required resource type"; exit 1; fi',
            '  sleep 5',
            'done']


def readiness(resources, namespace, deployments, lock, types=(), gate=False):
    """Bound the same deployment-existence/rollout checks used by Infra's hook, then wait for the resource types later releases need."""
    commands = ['set -eu']
    for deployment in deployments:
        commands += [
            'attempt=0',
            'until timeout 15s kubectl --namespace ' + namespace + ' get deployment ' + deployment + ' >/dev/null 2>&1; do',
            '  attempt=$((attempt + 1)); if [ "$attempt" -ge 30 ]; then timeout 15s kubectl --namespace ' + namespace + ' get deployment ' + deployment + '; exit 1; fi; sleep 10',
            'done',
            'timeout 330s kubectl --namespace ' + namespace + ' rollout status deployment/' + deployment + ' --timeout=300s',
        ]
    if types:
        commands += served_checks(types)
    # A release others depend on must not report success before its check has finished. The Helm provider (2.17.0) passes wait_for_jobs only when it upgrades a
    # release, never when it installs one, so on a first apply an ordinary Job is not waited for. Helm always waits for a hook Job.
    hook = {'helm.sh/hook': 'post-install,post-upgrade', 'helm.sh/hook-delete-policy': 'before-hook-creation'} if gate else None
    # Changing the readiness recipe must create a new immutable Job.
    identity = hashlib.sha256(json.dumps([resources, commands, {'runAsUser': 0}] + ([hook] if hook else []), sort_keys=True).encode()).hexdigest()[:12]
    name = 'kit-ready-' + identity
    resources.extend([
        {'apiVersion': 'v1', 'kind': 'ServiceAccount', 'metadata': {'name': name, 'namespace': namespace}},
        {'apiVersion': 'rbac.authorization.k8s.io/v1', 'kind': 'Role',
         'metadata': {'name': name, 'namespace': namespace},
         'rules': [{'apiGroups': ['apps'], 'resources': ['deployments'], 'verbs': ['get', 'list', 'watch']}]},
        {'apiVersion': 'rbac.authorization.k8s.io/v1', 'kind': 'RoleBinding',
         'metadata': {'name': name, 'namespace': namespace},
         'roleRef': {'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'Role', 'name': name},
         'subjects': [{'kind': 'ServiceAccount', 'name': name, 'namespace': namespace}]},
        {'apiVersion': 'batch/v1', 'kind': 'Job', 'metadata': dict({'name': name, 'namespace': namespace}, **({'annotations': dict(hook)} if hook else {})),
         'spec': {'backoffLimit': 0, 'activeDeadlineSeconds': 1800,
                  'template': {'metadata': {'annotations': {'sidecar.istio.io/inject': 'false'}},
                               # Match the locked hook: rancher/shell makes /run root-only.
                               'spec': {'restartPolicy': 'Never', 'serviceAccountName': name,
                                        'securityContext': {'runAsNonRoot': False, 'runAsUser': 0},
                                        'containers': [{'name': 'readiness', 'image': image(lock, 'rancher/shell:v0.1.25'),
                                                        'command': ['/bin/sh', '-c', '\n'.join(commands)]}]}}}},
    ])


def build_mesh(files, config, lock):
    mesh = yaml(files['utils/istio-mesh/nodeport/iop-mosip.yaml'])
    spec = mesh['spec']
    spec.update(hub='docker.io/istio', tag='1.22.0')
    spec['values'] = {'pilot': {'image': image(lock, 'docker.io/istio/pilot:1.22.0')},
                      # Native injector concatenates hub/image:tag for istio-init.
                      'global': {'proxy': {'image': 'proxyv2'},
                                 'tag': '1.22.0@' + image(lock, 'docker.io/istio/proxyv2:1.22.0').split('@', 1)[1]}}
    # Operator-generated resources retain their IstioOperator parent identity;
    # generated workload pods also carry the environment label explicitly.
    labels = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': config['environment'] + '-sandbox-kit'}
    components = spec['components']
    def label_overlay(component, deployment):
        patches = [{'path': prefix + '.' + key, 'value': value}
                   for prefix in ['metadata.labels', 'spec.template.metadata.labels']
                   for key, value in labels.items()]
        component.setdefault('k8s', {})['overlays'] = [
            {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'name': deployment, 'patches': patches}]
    label_overlay(components.setdefault('pilot', {}), 'istiod')
    for gateway in components['ingressGateways']:
        label_overlay(gateway, gateway['name'])
    resources = [mesh]
    resources += [yaml(files['utils/istio-mesh/nodeport/istio-monitoring/' + name])
                  for name in ['PodMonitor.yaml', 'ServiceMonitor.yaml']]
    readiness(resources, 'istio-system', ['istiod', 'istio-ingressgateway', 'istio-ingressgateway-internal'], lock, ISTIO_TYPES, gate=True)
    mark_ownership(resources, config['environment'])
    return {'resources': resources}


def build_httpbin(files, config, lock):
    resources = []
    for name in ['deployment.yaml', 'deployment-busybox-curl.yaml', 'svc.yaml', 'vs.yaml']:
        resources += documents(files['utils/httpbin/' + name])
    for resource in resources:
        resource.setdefault('metadata', {})['namespace'] = 'httpbin'
    pin_images(resources, lock)
    readiness(resources, 'httpbin', ['httpbin', 'busybox-curl'], lock)
    mark_ownership(resources, config['environment'])
    return {'resources': resources}


def build_global(files, config):
    raw = files['utils/global_configmap.yaml'].decode()
    raw = raw.replace('${ENV}', config['domain']).replace('${VERSION}', config['environment'])
    if '${' in raw:
        raise ValueError('Unresolved global configuration input')
    resource = yaml(raw.encode())
    from esignet_contract import capability
    if not capability(config):
        resource['data'].pop('mosip-esignet-host')
    mark_ownership([resource], config['environment'])
    return resource['data']


def build_logging(files, config, lock):
    namespace = 'cattle-logging-system'
    resources = [yaml(files['utils/logging/' + name]) for name in
                 ['clusteroutput-elasticsearch.yaml', 'clusterflow-elasticsearch.yaml']]
    script = files['hooks/post_logging-setup.sh'].decode()
    payloads = re.findall(r"-d'\s*(\{.*?\})\s*'", script, re.S)
    if len(payloads) != 2:
        raise ValueError('Pinned Elasticsearch initialization recipe changed')
    policy, template = [json.loads(value) for value in payloads]
    data = {'policy.json': json.dumps(policy), 'template.json': json.dumps(template)}
    for name, raw in sorted(files.items()):
        if name.startswith('utils/logging/dashboards/') and name.endswith('.ndjson'):
            content = raw.decode().replace('___DB_PREFIX_INDEX___', config['domain'])
            for line in content.splitlines():
                if line.strip():
                    json.loads(line)
            data[Path(name).name] = content
    if len(data) != 7:
        raise ValueError('Pinned dashboard set changed')
    identity = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:12]
    name = 'kit-logging-init-' + identity
    resources.append({'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'name': name, 'namespace': namespace}, 'data': data})
    commands = ['set -eu', 'command -v curl >/dev/null; command -v jq >/dev/null',
                'attempt=0; until curl --fail --silent --show-error --connect-timeout 5 --max-time 20 "http://elasticsearch-master:9200/_cluster/health?wait_for_status=yellow&timeout=15s" > /tmp/health.json && jq -e \'.status == "yellow" or .status == "green"\' /tmp/health.json >/dev/null; do',
                '  attempt=$((attempt + 1)); [ "$attempt" -lt 60 ] || exit 1; sleep 5', 'done']
    for endpoint, filename in [('_ilm/policy/3_days_delete_policy', 'policy.json'), ('_index_template/logstash_template', 'template.json')]:
        commands += ['curl --fail --silent --show-error --connect-timeout 10 --max-time 30 -X PUT "http://elasticsearch-master:9200/' + endpoint + '" -H "Content-Type: application/json" --data-binary @/inputs/' + filename + ' > /tmp/response.json',
                     "jq -e '.acknowledged == true' /tmp/response.json >/dev/null"]
    commands += ['attempt=0; until curl --fail --silent --show-error --connect-timeout 5 --max-time 15 http://elasticsearch-kibana:5601/api/status >/dev/null; do',
                 '  attempt=$((attempt + 1)); [ "$attempt" -lt 60 ] || exit 1; sleep 5', 'done',
                 'for file in /inputs/*.ndjson; do',
                 '  curl --fail --silent --show-error --connect-timeout 10 --max-time 60 -X POST "http://elasticsearch-kibana:5601/api/saved_objects/_import?overwrite=true" -H "kbn-xsrf: true" --form "file=@$file" > /tmp/import.json',
                 "  jq -e '.success == true and ((.errors // []) | length == 0)' /tmp/import.json >/dev/null", 'done']
    resources.append({'apiVersion': 'batch/v1', 'kind': 'Job', 'metadata': {'name': name, 'namespace': namespace},
                      'spec': {'backoffLimit': 0, 'activeDeadlineSeconds': 1200,
                               'template': {'metadata': {'annotations': {'sidecar.istio.io/inject': 'false'}},
                                            'spec': {'automountServiceAccountToken': False, 'restartPolicy': 'Never',
                                                     'containers': [{'name': 'initialize', 'image': image(lock, 'rancher/shell:v0.1.25'),
                                                                     'command': ['/bin/sh', '-c', '\n'.join(commands)],
                                                                     'volumeMounts': [{'name': 'inputs', 'mountPath': '/inputs', 'readOnly': True}]}],
                                                     'volumes': [{'name': 'inputs', 'configMap': {'name': name}}]}}}})
    mark_ownership(resources, config['environment'])
    return {'resources': resources}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--configuration', type=Path, required=True)
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--lock', type=Path, default=KIT / 'upstream-lock.json')
    parser.add_argument('--credentials', type=Path, help='Protected per-environment credentials; required for non-fixture inputs')
    args = parser.parse_args()
    config = json.loads(args.configuration.read_bytes())
    validate_configuration(config)
    protected = credentials(args.credentials, config['offline_fixture'])
    if config['environment'] == 'shared':
        raise ValueError('Shared environment identity is reserved')
    lock = json.loads(args.lock.read_bytes())
    files = source_files()
    inputs = {'mesh': build_mesh(files, config, lock), 'httpbin': build_httpbin(files, config, lock),
              'global': build_global(files, config), 'logging-init': build_logging(files, config, lock)}
    dsf = yaml(files['dsf/mosip-platform-java21/prereq-dsf.yaml'])
    for chart in lock['charts']:
        for use in chart['uses']:
            if use['layer'] != 'prereq':
                continue
            name = use['release']
            reference = dsf['apps'][name]
            path = reference.get('valuesFile', '').replace('$WORKDIR/', '')
            values = yaml(files[path]) if path else {}
            package = args.cache / chart['cache_filename']
            if hashlib.sha256(package.read_bytes()).hexdigest() != chart['sha256']:
                raise ValueError('Prerequisite chart package changed')
            values, sets, changes = compile_inputs(config, name, values, reference.get('set', {}), package, lock)
            if name == 'rancher-monitoring-crd':
                # Helm hooks bypass post-renderers. Pin through the chart's native
                # image values and retain its own CRD readiness implementation.
                repository, digest = image(lock, 'rancher/shell:v0.1.25').rsplit('@', 1)
                values['image'] = {'repository': repository, 'tag': 'v0.1.25@' + digest}
            if name == 'rancher-monitoring':
                # All native install/upgrade hooks bypass Helm post-rendering.
                for target, source, tag in [
                        (values.setdefault('global', {}).setdefault('kubectl', {}), 'rancher/kubectl:v1.20.2', 'v1.20.2'),
                        (values.setdefault('upgrade', {}).setdefault('image', {}), 'rancher/shell:v0.1.25', 'v0.1.25')]:
                    repository, digest = image(lock, source).rsplit('@', 1)
                    target.update(repository=repository, tag=tag + '@' + digest)
                webhook = values.setdefault('prometheusOperator', {}).setdefault('admissionWebhooks', {}).setdefault('patch', {}).setdefault('image', {})
                digest = image(lock, 'docker.io/rancher/mirrored-ingress-nginx-kube-webhook-certgen:v20221220-controller-v1.5.1-58-g787ea74b6').rsplit('@', 1)[1]
                webhook.update(registry='docker.io', repository='rancher/mirrored-ingress-nginx-kube-webhook-certgen',
                               tag='v20221220-controller-v1.5.1-58-g787ea74b6', sha=digest.removeprefix('sha256:'))
                if protected:
                    values.setdefault('grafana', {})['adminPassword'] = protected['grafana_admin_password']
            inputs[name] = {'values': values, 'sets': sets}
    args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
    records = {}
    for name, content in inputs.items():
        path = args.output / (name + '.json')
        path.write_text(json.dumps(content, indent=2) + '\n')
        path.chmod(0o600)
        records[name] = {'path': str(path.resolve()), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    result = {'inputs': records, 'configuration_sha256': hashlib.sha256(args.configuration.read_bytes()).hexdigest(),
              'offline_fixture': config['offline_fixture'], 'alerting': 'skipped: upstream Slack parameters absent',
              'runtime_accepted': False}
    (args.output / 'inputs.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'inputs': len(records), 'offline_fixture': config['offline_fixture'], 'runtime_accepted': False}))


if __name__ == '__main__':
    main()

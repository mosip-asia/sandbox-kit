#!/usr/bin/env python3
"""Render only changed prerequisites offline; publish counts/hashes, not values."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from render_reference_charts import documents
from verify_effective_manifests import inspect
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'operations'))
from pin_manifest_images import pin_images, pin_operator_images, mark_ownership


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'cache', 'compiled', 'helm', 'istioctl', 'istio-manifests', 'private-output', 'report']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--environment', required=True)
    args = parser.parse_args()
    lock = json.loads(args.lock.read_bytes())
    args.private_output.mkdir(parents=True, exist_ok=True, mode=0o700)
    kubeconfig = args.private_output / 'offline-kubeconfig'
    kubeconfig.write_text('apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n')
    kubeconfig.chmod(0o600)
    env = dict(os.environ, KUBECONFIG=str(kubeconfig.resolve()),
               HELM_CACHE_HOME=str(args.private_output / 'helm-cache'),
               HELM_CONFIG_HOME=str(args.private_output / 'helm-config'),
               HELM_DATA_HOME=str(args.private_output / 'helm-data'))
    results = []

    def check(name, docs):
        containers = pin_images(docs, lock)
        operators = pin_operator_images(docs, lock)
        owned = mark_ownership(docs, args.environment)
        errors = inspect(docs, lock)
        if errors:
            raise ValueError('Effective prerequisite checks failed: ' + name)
        output = args.private_output / (name + '.json')
        output.write_text(json.dumps(docs, sort_keys=True))
        output.chmod(0o600)
        results.append({'release': name, 'resources': owned, 'containers_pinned': containers,
                        'operator_images_pinned': operators,
                        'render_sha256': hashlib.sha256(output.read_bytes()).hexdigest(), 'passed': True})

    for chart in lock['charts']:
        for use in chart['uses']:
            if use['layer'] != 'prereq':
                continue
            name = use['release']
            inputs = json.loads((args.compiled / (name + '.json')).read_bytes())
            values = args.private_output / (name + '-values.json')
            values.write_text(json.dumps(inputs['values']))
            values.chmod(0o600)
            package = args.cache / chart['cache_filename']
            if hashlib.sha256(package.read_bytes()).hexdigest() != chart['sha256']:
                raise ValueError('Changed prerequisite package')
            namespace = 'cattle-monitoring-system' if name.startswith('rancher-monitoring') else 'cattle-logging-system'
            command = [str(args.helm.resolve()), 'template', name, str(package.resolve()), '--namespace', namespace,
                       '--kube-version', '1.28.9', '--values', str(values.resolve())]
            for key, value in sorted(inputs['sets'].items()):
                command += ['--set', key + '=' + (str(value).lower() if isinstance(value, bool) else str(value))]
            result = subprocess.run(command, env=env, capture_output=True, timeout=45)
            (args.private_output / (name + '.stderr')).write_bytes(result.stderr)
            if result.returncode:
                raise RuntimeError('Protected Helm render failed: ' + name)
            rendered = documents(result.stdout)
            hooks = [obj for obj in rendered if any(
                phase.strip() in ('pre-install', 'post-install', 'pre-upgrade', 'post-upgrade',
                                  'pre-rollback', 'post-rollback', 'pre-delete', 'post-delete')
                for phase in (obj.get('metadata', {}).get('annotations', {}) or {}).get('helm.sh/hook', '').split(','))]
            if hooks and inspect(hooks, lock):
                raise ValueError('Native prerequisite hook images are not locked before post-rendering: ' + name)
            check(name, rendered)
    for name in ['mesh', 'httpbin', 'logging-init']:
        check(name, json.loads((args.compiled / (name + '.json')).read_bytes())['resources'])

    mesh = json.loads((args.compiled / 'mesh.json').read_bytes())['resources'][0]
    mesh_path = args.private_output / 'istio-operator-input.json'
    mesh_path.write_text(json.dumps(mesh))
    result = subprocess.run([str(args.istioctl.resolve()), 'manifest', 'generate', '--manifests',
                             str(args.istio_manifests.resolve()), '-f', str(mesh_path.resolve())],
                            env=env, capture_output=True, timeout=45)
    (args.private_output / 'mesh-vendor.stderr').write_bytes(result.stderr)
    if result.returncode:
        raise RuntimeError('Pinned vendor mesh generation failed')
    generated = documents(result.stdout)
    deployments = [r for r in generated if r['kind'] == 'Deployment']
    if {r['metadata']['name'] for r in deployments} != {'istiod', 'istio-ingressgateway', 'istio-ingressgateway-internal'}:
        raise ValueError('Unexpected generated mesh deployment set')
    injector = next(r for r in generated if r['kind'] == 'ConfigMap' and r['metadata']['name'] == 'istio-sidecar-injector')
    mesh_config = next(r for r in generated if r['kind'] == 'ConfigMap' and r['metadata']['name'] == 'istio')
    injection_files = {}
    for name, content in [('inject', injector['data']['config']), ('values', injector['data']['values']),
                          ('mesh', mesh_config['data']['mesh'])]:
        path = args.private_output / ('injection-' + name + '.json')
        path.write_text(content)
        path.chmod(0o600)
        injection_files[name] = str(path.resolve())
    workloads = json.loads((args.compiled / 'httpbin.json').read_bytes())['resources']
    for workload in (r for r in workloads if r['kind'] == 'Deployment'):
        path = args.private_output / 'injection-workload.json'
        path.write_text(json.dumps(workload))
        path.chmod(0o600)
        result = subprocess.run([str(args.istioctl.resolve()), 'kube-inject', '-f', str(path.resolve()),
                                 '--injectConfigFile', injection_files['inject'],
                                 '--valuesFile', injection_files['values'], '--meshConfigFile', injection_files['mesh']],
                                env=env, capture_output=True, timeout=45)
        if result.returncode:
            raise RuntimeError('Pinned vendor injection failed')
        injected = documents(result.stdout)
        pod = injected[0]['spec']['template']['spec']
        if not {'istio-init', 'istio-proxy'} <= {r['name'] for r in (pod.get('initContainers') or []) + pod['containers']}:
            raise ValueError('Native injection omitted the proxy or init container')
        # Check the actual output before pinning so malformed references cannot be repaired away.
        if inspect(injected, lock):
            raise ValueError('Native injected images differ from locked digests')
        check('injected-' + workload['metadata']['name'], injected)
    check('mesh-generated', generated)
    report = {'offline_only': True, 'cloud_calls': 0, 'results': results,
              'generated_mesh_deployments': 3, 'injected_proxy_image_locked': True,
              'checker_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), 'runtime_accepted': False}
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'renders_passed': len(results), 'runtime_accepted': False}))


if __name__ == '__main__':
    main()

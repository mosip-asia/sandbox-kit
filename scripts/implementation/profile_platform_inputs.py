#!/usr/bin/env python3
"""Compile single-cluster platform inputs for a selection-profile environment (review only).

Reuses the reference prerequisites compiler (build_prerequisite_inputs) for the
global ConfigMap, the IstioOperator mesh and the monitoring CRD chart, and drops
what the profile does not run (D5): no OBS cluster, Rancher, monitoring stack,
logging or httpbin. The monitoring CRDs stay because sixteen selected charts
render ServiceMonitor objects. The size's platform policy sets the sidecar proxy
and istiod requests in the IstioOperator values; limits stay at Istio's defaults.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path

from build_kit_values import compile_inputs, validate_configuration
from build_prerequisite_inputs import build_global, build_mesh, image, source_files
from collect_upstream_charts import yaml
from profile_mosip_inputs import resolve_environment
from profile_selection import selection_profiles
from profile_sizes import settings

# Istio 1.22 defaults (manifests/charts/istio-control/istio-discovery/values.yaml); limits are kept.
PROXY_LIMITS = {'cpu': '2000m', 'memory': '1024Mi'}
PLATFORM_RELEASES = ('rancher-monitoring-crd',)  # istio-operator's chart is the pinned Istio artifact, checked by its module


def apply_platform_policy(mesh, policy):
    """Sidecar and istiod requests from a "measured" size platform policy; "chart" keeps Istio defaults."""
    mesh = copy.deepcopy(mesh)
    if policy['mode'] == 'chart':
        return mesh
    spec = mesh['resources'][0]['spec']
    sidecar = policy['sidecar']
    spec['values']['global']['proxy']['resources'] = {
        'requests': {'cpu': '%dm' % sidecar['cpu_m'], 'memory': '%dMi' % sidecar['memory_mi']}, 'limits': dict(PROXY_LIMITS)}
    istiod = policy['istiod']
    spec['components']['pilot'].setdefault('k8s', {})['resources'] = {
        'requests': {'cpu': '%dm' % istiod['cpu_m'], 'memory': '%dMi' % istiod['memory_mi']}}
    return mesh


def compile_profile_platform(config, cache, lock, size=None, environment=None):
    profile = config.get('profile') if isinstance(config, dict) else None
    if profile not in selection_profiles():
        raise ValueError('Hackathon deployment/value compilation is gated')
    validate_configuration(config, (profile,))
    resolve_environment(config, environment)
    _, size_policy, _ = settings(profile, size)
    files = source_files()
    mesh = build_mesh(files, config, lock)
    if mesh['resources'][0].get('kind') != 'IstioOperator':
        raise ValueError('Pinned mesh input changed; review the platform policy')
    outputs = {'global': build_global(files, config), 'mesh': apply_platform_policy(mesh, size_policy['platform'])}
    dsf = yaml(files['dsf/mosip-platform-java21/prereq-dsf.yaml'])
    # The platform charts compile against the base lock, so their eSignet capability follows that lock;
    # the global ConfigMap above keeps the eSignet host when the environment runs eSignet.
    from esignet_contract import scope
    chart_config = dict(config, capabilities={'esignet': {'enabled': scope(lock)}})
    for name in PLATFORM_RELEASES:
        rows = [c for c in lock['charts'] if any(u['layer'] == 'prereq' and u['release'] == name for u in c['uses'])]
        if len(rows) != 1:
            raise ValueError('Platform release needs one locked chart: ' + name)
        package = cache / rows[0]['cache_filename']
        if hashlib.sha256(package.read_bytes()).hexdigest() != rows[0]['sha256']:
            raise ValueError('Prerequisite chart package changed')
        reference = dsf['apps'][name]
        path = reference.get('valuesFile', '').replace('$WORKDIR/', '')
        values, sets, _ = compile_inputs(chart_config, name, yaml(files[path]) if path else {}, reference.get('set', {}), package, lock, (profile,))
        # As in the reference compiler: hooks bypass post-renderers, so pin through native image values.
        repository, digest = image(lock, 'rancher/shell:v0.1.25').rsplit('@', 1)
        values['image'] = {'repository': repository, 'tag': 'v0.1.25@' + digest}
        outputs[name] = {'values': values, 'sets': sets}
    return outputs


def write_inputs(outputs, directory):
    """Write each compiled input as <name>.json with its digest, as the reference compiler does."""
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    records = {}
    for name, content in sorted(outputs.items()):
        path = directory / (name + '.json')
        path.write_text(json.dumps(content, indent=2, sort_keys=True) + '\n')
        path.chmod(0o600)
        records[name] = {'path': path.name, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    return records


def main():
    from kit_environments import kit_configuration
    from profile_selection import KIT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True, help='a selection-profile environment declared in sandbox-kit.config.json')
    parser.add_argument('--size', help='size tier (default: the environment size)')
    parser.add_argument('--cache', type=Path, default=KIT / 'private/upstream-artifacts')
    parser.add_argument('--lock', type=Path, default=KIT / 'upstream-lock.json')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--offline-fixture', action='store_true', help='fixture inputs for local plans; no cluster identity')
    args = parser.parse_args()
    if not args.offline_fixture:
        parser.error('only --offline-fixture inputs are produced locally; live inputs need the reviewed cluster identity')
    from kit_environments import environment
    config = kit_configuration(args.environment, offline_fixture=True)
    lock = json.loads(args.lock.read_bytes())
    outputs = compile_profile_platform(config, args.cache, lock, args.size or environment(args.environment)['size'])
    records = write_inputs(outputs, args.output)
    print(json.dumps({'environment': args.environment, 'inputs': records, 'runtime_accepted': False}, indent=1))


if __name__ == '__main__':
    main()

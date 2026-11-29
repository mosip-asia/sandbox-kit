#!/usr/bin/env python3
"""Layer variables for the reference stage reviews, derived from the config, the lock and the compiled inputs.

`platform_tfvars` writes the `main.tfvars.json` content of the platform stage: the contract configuration the machines
layer also takes, and a `reference` object naming every compiled input and locked chart by its runner path and digest.
The addresses of the two support hosts are the placeholder `cluster-handoff` replaces with the live ones.
"""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kit_environments import runner_source_path

BUNDLE = '/home/runner/work/_temp/reference/'
SOURCE = runner_source_path()
PLACEHOLDER_IP = '10.255.255.254'
OBSERVATION_PLACEHOLDER_IP = '10.255.255.253'  # distinct, so cluster-handoff can replace each cluster's address on its own


def placeholder(cluster):
    return OBSERVATION_PLACEHOLDER_IP if cluster == 'observ' else PLACEHOLDER_IP
ISTIO_OPERATOR_SHA = '6392806a0c19acd7ffeb63e0721273461475e39fc94ddb5bea23796724d1af49'  # pinned in modules/istio-operator


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def locked_charts(lock, layer):
    """release -> chart digest for every locked chart that a layer uses."""
    found = {}
    for chart in lock['charts']:
        for use in chart.get('uses', []):
            if use['layer'] == layer:
                if use['release'] in found and found[use['release']] != chart['sha256']:
                    raise ValueError('Two locked charts for %s/%s' % (layer, use['release']))
                found[use['release']] = chart['sha256']
    return found


def observation_charts(record, lock):
    """The observation releases: Rancher and ingress-nginx from the observation artifact record, and the keycloak chart
    the external layer already locks."""
    charts = {c['name']: c['sha256'] for c in record['charts']}
    if set(charts) != {'rancher', 'ingress-nginx'}:
        raise ValueError('The observation artifact record must name the Rancher and ingress-nginx charts')
    charts['keycloak'] = locked_charts(lock, 'external')['keycloak']
    return charts


def input_records(directory, names, prefix):
    """{name: {path, sha256}} for compiled inputs; every name must exist as <directory>/<name>.json."""
    records = {}
    for name in sorted(names):
        file = Path(directory) / (name + '.json')
        if not file.is_file():
            raise ValueError('Compiled input is missing: ' + str(file.name))
        records[name] = {'path': BUNDLE + prefix + name + '.json', 'sha256': digest(file.read_bytes())}
    return records


def chart_paths(digests):
    return {release: BUNDLE + 'charts/' + sha + '.tgz' for release, sha in sorted(digests.items())}


def platform_tfvars(configuration, compiled, lock, observation_record, groups=('prerequisites', 'external', 'observation')):
    """`compiled` is the directory compile_reference_inputs.py wrote (prerequisites/, external/ and observation/ inside it)."""
    compiled = Path(compiled)
    names = lambda folder: {p.stem for p in (compiled / folder).glob('*.json')}
    prerequisites = locked_charts(lock, 'prereq')
    prerequisites['istio-operator'] = ISTIO_OPERATOR_SHA
    external = locked_charts(lock, 'external')
    observation = observation_charts(observation_record, lock)
    storage = lock['foundation_test']['artifact_hashes']['csi.tgz']
    reference = {
        'stage': 'complete',
        'main_kubeconfig_path': BUNDLE + 'main.kubeconfig', 'observation_kubeconfig_path': BUNDLE + 'observ.kubeconfig',
        'lock_path': SOURCE + 'upstream-lock.json', 'postrenderer_path': SOURCE + 'scripts/operations/pin_manifest_images.py',
        'storage': {'chart_path': BUNDLE + 'charts/' + storage + '.tgz', 'main_server': PLACEHOLDER_IP, 'observation_server': OBSERVATION_PLACEHOLDER_IP},
        'prerequisites': {'chart_paths': chart_paths(prerequisites),
                          'inputs': input_records(compiled / 'prerequisites', names('prerequisites') - {'inputs'}, 'inputs/prerequisites/')
                          if 'prerequisites' in groups else {}},
        'external': {'chart_paths': chart_paths(external), 'inputs': input_records(compiled / 'external', names('external'), 'inputs/external/')
                     if 'external' in groups else {}},
        'observation': {'chart_paths': chart_paths(observation), 'inputs': input_records(compiled / 'observation', names('observation'), 'inputs/')
                        if 'observation' in groups else {}},
    }
    for group, charts in (('prerequisites', prerequisites), ('external', external), ('observation', observation)):
        for release in reference[group]['inputs']:
            if release not in charts and not (group == 'external' and release in ('bootstrap', 'postgres-credential')) \
                    and not (group == 'prerequisites' and release in ('global', 'mesh', 'httpbin', 'logging-init')):
                raise ValueError('Input %s/%s has no locked chart' % (group, release))
    return {'configuration': configuration, 'reference': reference}


def mosip_tfvars(configuration, compiled, lock):
    """The MOSIP layer variables. `compiled` is the directory compile_reference_inputs.py wrote (mosip/ inside it); every
    compiled input needs exactly one locked chart, except the retained conf-secrets owner, which is a chart of its own."""
    charts = locked_charts(lock, 'mosip')
    inputs = input_records(Path(compiled) / 'mosip', {p.stem for p in (Path(compiled) / 'mosip').glob('*.json')}, 'inputs/')
    if set(inputs) != set(charts):
        raise ValueError('Compiled MOSIP inputs and locked MOSIP charts differ: ' + ', '.join(sorted(set(inputs) ^ set(charts))))
    return {'configuration': configuration,
            'applications': {'kubeconfig_path': BUNDLE + 'main.kubeconfig', 'chart_paths': chart_paths(charts), 'inputs': inputs,
                             'lock_path': SOURCE + 'upstream-lock.json',
                             'postrenderer_path': SOURCE + 'scripts/operations/pin_manifest_images.py'}}


def observation_tfvars(configuration, compiled, lock, observation_record):
    """The observation stage's layer variables: the platform layer in its `observation` stage, with only the observation
    charts and inputs named. The support host addresses are the placeholder `cluster-handoff` replaces."""
    full = platform_tfvars(configuration, compiled, lock, observation_record, groups=('observation',))['reference']
    reference = dict(full, stage='observation', prerequisites={'chart_paths': {}, 'inputs': {}}, external={'chart_paths': {}, 'inputs': {}})
    return {'configuration': configuration, 'reference': reference}

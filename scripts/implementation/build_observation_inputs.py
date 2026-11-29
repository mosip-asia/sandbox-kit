#!/usr/bin/env python3
"""Compile pinned OBS Helm settings as data, without executing upstream hooks.

Outputs are protected source inputs only. Chart/image closure, Rancher auth and
cluster import must be checked before any deployment group is enabled.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path

from collect_upstream_charts import yaml
from build_rancher_system_inputs import compile_system_inputs

KIT = Path(__file__).resolve().parents[2]
SOURCE = KIT / 'terraform/upstream/infra-observation'
from kit_environments import reference_identity

DOMAIN = reference_identity()['domain']
PINS = {'9b708fefbda9af5dd0b566317a2ce3b25d76dfe9', '3c6e5c4e379e0f26bfa9cf31ad762d9037764bc1'}


def source_files(root=SOURCE):
    manifest = json.loads((root / 'source-manifest.json').read_bytes())
    files = {}
    for row in manifest['files']:
        path = Path(row['path'])
        if row['commit'] not in PINS or path.is_absolute() or '..' in path.parts or row['path'] in files:
            raise ValueError('Unexpected OBS source identity')
        raw = (root / path).read_bytes()
        if hashlib.sha256(raw).hexdigest() != row['sha256']:
            raise ValueError('Pinned OBS source changed')
        files[row['path']] = raw
    if len(files) != 6:
        raise ValueError('Incomplete OBS source set')
    return files


def compile_inputs(passwords, root=SOURCE, lock=None):
    if set(passwords) != {'rancher_bootstrap_password', 'keycloak_admin_password', 'keycloak_database_password', 'postgres_admin_password', 'keycloak_management_password'}:
        raise ValueError('Explicit retained OBS credentials required')
    if any(not isinstance(v, str) or len(v) < 32 for v in passwords.values()) or len(set(passwords.values())) != 5:
        raise ValueError('Distinct OBS credentials of at least 32 characters required')
    files = source_files(root)
    system = compile_system_inputs(lock if lock is not None else json.loads((KIT / 'upstream-lock.json').read_bytes()))
    keycloak = yaml(files['observation/keycloak/values.yaml'])
    keycloak['auth']['adminPassword'] = passwords['keycloak_admin_password']
    keycloak['auth']['managementPassword'] = passwords['keycloak_management_password']
    keycloak['image'] = {'repository': 'mosipid/mosip-artemis-keycloak', 'tag': '1.2.0.1', 'pullPolicy': 'Always'}
    keycloak['postgresql'] = {'image': {'repository': 'mosipint/postgresql', 'tag': '14.2.0-debian-10-r70'},
                              'auth': {'password': passwords['keycloak_database_password'],
                                       'postgresPassword': passwords['postgres_admin_password']}}
    # The upstream default iam.<domain> collides with the main MOSIP IAM.
    keycloak['ingress']['hostname'] = 'iam-observ.' + DOMAIN
    rancher = {'hostname': 'rancher.' + DOMAIN, 'ingress': {'enabled': True, 'includeDefaultExtraAnnotations': True,
               'extraAnnotations': {'kubernetes.io/ingress.class': 'nginx'}}, 'rancherImage': 'rancher/rancher',
               'replicas': 1, 'tls': 'external', 'bootstrapPassword': passwords['rancher_bootstrap_password'],
               'useBundledSystemChart': True, 'extraEnv': system['root_environment']}
    ingress = {'controller': {'service': {'type': 'NodePort', 'nodePorts': {'http': 30080, 'https': 30443}},
                              'config': {'use-forwarded-headers': 'true'}}}
    return {'ingress-nginx': {'namespace': 'ingress-nginx', 'version': '4.10.0', 'values': ingress},
            'rancher': {'namespace': 'cattle-system', 'version': '2.8.3', 'values': rancher,
                        'system_chart_values': system['controller_values']},
            'keycloak': {'namespace': 'keycloak', 'version': '7.1.18', 'values': keycloak}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--credentials', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if args.credentials.stat().st_mode & 0o077:
        raise ValueError('OBS credential file must be private')
    inputs = compile_inputs(json.loads(args.credentials.read_bytes()))
    args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
    if args.output.stat().st_mode & 0o077:
        raise ValueError('OBS output directory must be private')
    hashes = {}
    for name, value in inputs.items():
        target = args.output / (name + '.json')
        # Exclusive creation prevents overwriting a credential-bearing symlink.
        with open(target, 'x', opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
            stream.write(json.dumps(value, indent=2) + '\n')
        hashes[name] = hashlib.sha256(target.read_bytes()).hexdigest()
    print(json.dumps({'inputs_sha256': hashes, 'deployment_enabled': False, 'runtime_accepted': False,
                      'remaining': ['chart and image closure', 'owned Helm releases', 'Rancher auth integration', 'main cluster import']}))


if __name__ == '__main__':
    main()

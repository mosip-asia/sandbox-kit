#!/usr/bin/env python3
"""Derive non-secret IAM assertions from the unchanged hash-locked init chart."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import tarfile

from collect_upstream_charts import yaml
from kit_environments import reference_identity



# Rule read from the final source-bearing layer of the immutable init image.
# Refuse a new consumer image until its behavior is independently reviewed.
CONSUMER_DIGEST = 'sha256:c7f60de9b7edaa4334876105f97f87f5631d810ff75c04be33ef535e0494619b'
CONSUMER_SOURCE_SHA256 = '4ea723398575ae24debe1008052d49786afb8ac204f1d23339b44e3f8f1cd433'


def client_secret_names(values, lock):
    consumers=[r for r in lock['reference_image_manifests'] if r['repository']=='mosipid/keycloak-init']
    if len(consumers)!=1 or consumers[0]['linux_amd64_digest']!=CONSUMER_DIGEST:
        raise ValueError('Keycloak consumer rule requires a new pinned-source review')
    names={entry['name'] for entry in values['clientSecrets']}
    if len(names)!=len(values['clientSecrets']): raise ValueError('Duplicate client secret reference')
    for realm in values['keycloak']['realms'].values():
        for client in realm['clients']:
            if client.get('public_client'):
                if client['name']!='mosip-toolkit-android-client':
                    raise ValueError('Pinned public-client implementation hardcodes a different identity')
            elif 'saroles' in client:
                names.add((client['name']+'_secret').replace('-','_'))
            else: raise ValueError('Client has no pinned creation branch')
    return sorted(names)


def derive(lock, cache):
    matches = [c for c in lock['charts'] if c['chart'] == 'keycloak-init']
    if len(matches) != 1 or matches[0]['status'] != 'package_verified':
        raise ValueError('One verified Keycloak init chart required')
    chart = matches[0]; package = cache / chart['cache_filename']
    if hashlib.sha256(package.read_bytes()).hexdigest() != chart['sha256']:
        raise ValueError('Keycloak init chart bytes changed')
    with tarfile.open(package) as archive:
        raw = archive.extractfile('keycloak-init/values.yaml').read()
    values = yaml(raw)
    from build_external_bootstrap import verify_sources, SOURCE
    verify_sources()
    dsf_path = SOURCE / 'Helmsman/dsf/mosip-platform-java21/external-dsf.yaml'
    manifest_path = SOURCE / 'source-manifest.json'
    dsf_raw = dsf_path.read_bytes()
    sets = yaml(dsf_raw)['apps']['keycloak-init'].get('set', {})
    values = copy.deepcopy(values)
    for key, value in sets.items():
        if not key.startswith('keycloak.realms.'): continue
        target = values
        parts = key.split('.')
        for part in parts[:-1]: target = target.setdefault(part, {})
        target[parts[-1]] = value.replace('${domain_name}', reference_identity()['domain']) if isinstance(value, str) else value
    secret_names=client_secret_names(values,lock)
    realms = values['keycloak']['realms']
    contracts = {}
    for name, source in realms.items():
        if source['realm_config']['realm'] != name: raise ValueError('Source realm identity mismatch')
        clients, duplicates = {}, []
        for client in source['clients']:
            record = {'default_client_scopes': sorted(client.get('assign_client_scopes', [])),
                      'service_account_client_roles': {name: sorted(roles) for entry in client.get('sa_client_roles', []) for name, roles in entry.items()},
                      'forbidden_service_account_roles': sorted(client.get('del_saroles', [])), 'service_account_roles': sorted(client.get('saroles', [])),
                      'mappers': sorted(client.get('mappers', []), key=lambda m: m['mapper_name']),
                      'secret_reference': None if client.get('public_client') else (client['name']+'_secret').replace('-','_'),
                      'settings': {'standardFlowEnabled':True,'serviceAccountsEnabled':not bool(client.get('public_client')),
                                   'directAccessGrantsEnabled':True,
                                   **({'publicClient':True,'protocol':'openid-connect','redirectUris':client['redirect_urls'],'webOrigins':client['web_origins']}
                                      if client.get('public_client') else {'authorizationServicesEnabled':True,'redirectUris':['*'],'publicClient':False,'protocol':'openid-connect'})}}
            if client['name'] in clients:
                if clients[client['name']] != record: raise ValueError('Conflicting duplicate source client')
                duplicates.append(client['name'])
            clients[client['name']] = record
        def normalize(value):
            if isinstance(value, dict): return {key: normalize(row) for key, row in value.items()}
            if value in ('True', 'False'): return value == 'True'
            return value
        if source.get('users') or source.get('authentication') or source.get('del_realms') or source.get('del_clients') or source.get('del_roles'):
            raise ValueError('New IAM side effects require an explicit source-contract extension')
        contracts[name] = {'realm_settings': normalize(source['realm_config']),
                           'scope_settings': {s['name']: {k: s[k] for k in ('protocol', 'attributes') if k in s} for s in source['client_scopes']},
                           'enabled': str(source['realm_config']['enabled']).lower() == 'true',
                           'roles': sorted(source['roles']), 'client_scopes': sorted(s['name'] for s in source['client_scopes']),
                           'clients': dict(sorted(clients.items())), 'identical_duplicate_source_clients': duplicates}
    return {'schema_version': 1, 'version': chart['sha256'], 'chart_version': chart['version'],
            'values_sha256': hashlib.sha256(raw).hexdigest(), 'realms': contracts,
            'effective_values_source': {'manifest_sha256': hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
                                        'dsf_sha256': hashlib.sha256(dsf_raw).hexdigest()},
            'retained_secret_names':secret_names, 'consumer_digest':CONSUMER_DIGEST,'consumer_source_sha256':CONSUMER_SOURCE_SHA256,
            'scope': 'source realm settings, required roles/clients/scopes, scope attributes and assignments, client settings, retained secrets, realm and client service-account roles and mapper claims',
            'excluded': ['passwords', 'client secret values in public reports', 'user login', 'OIDC token issuance', 'browser SSO', 'undeclared privilege closure'],
            'runtime_accepted': False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--lock', type=Path, required=True); p.add_argument('--cache', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True); args = p.parse_args()
    contract = derive(json.loads(args.lock.read_bytes()), args.cache)
    with args.output.open('x') as stream: json.dump(contract, stream, indent=2); stream.write('\n')
    print(json.dumps({'realms': len(contract['realms']), 'clients': sum(len(r['clients']) for r in contract['realms'].values()), 'runtime_accepted': False}))


if __name__ == '__main__': main()

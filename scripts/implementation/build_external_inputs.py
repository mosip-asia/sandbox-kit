#!/usr/bin/env python3
"""Compile the fifteen pinned external releases and retained credential inputs.

No API calls or deployment. The caller must bind the retained external PostgreSQL
root password to the actual support host before enabling schema initialization.
"""
import argparse
import hashlib
import json
import os
import re
import datetime
from pathlib import Path
import tarfile

from build_external_bootstrap import resources, verify_sources, SOURCE
from build_kit_values import compile_inputs, validate_configuration
from collect_upstream_charts import yaml



PRE_DEPLOY_FIELDS = {'bootstrap','dbuser_password','keycloak_admin_password','keycloak_management_password',
                     'keycloak_database_password','keycloak_postgres_admin_password','keycloak_client_secrets'}


def bind_runtime_postgres(commands,credentials_path,credentials_sha256,transport_path,transport_sha256,
                          inventory_path,inventory_sha256,lock_sha256,authorization_id):
    """Merge only an authenticated support-host handoff after capacity exists.

    Pre-deployment credential bytes remain unchanged. The returned runtime input
    is sensitive and must be retained privately and reviewed before compilation.
    """
    import sys
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'operations'))
    from reference_runtime import read_bound
    from reference_cluster import verify_inventory
    from foundation_runner import reviewed_host_fingerprints
    if not isinstance(lock_sha256,str) or re.fullmatch('[0-9a-f]{64}',lock_sha256) is None:
        raise ValueError('Independent reviewed host-bootstrap lock digest required')
    from kit_environments import reference
    expected=reference()  # environment id and domain from sandbox-kit.config.json (D6)
    if os.environ.get('KIT_OPERATION_GUARD')!='environment/'+commands.environment or commands.environment!=expected['id'] or commands.now()>=commands.expiry:
        raise ValueError('Live reference guard and deadline required')
    def obj(path,digest):
        raw=read_bound(path,digest)
        if len(raw)>1024*1024:raise ValueError('Oversized runtime handoff input')
        def unique(pairs):
            result={}
            for k,v in pairs:
                if k in result:raise ValueError('Duplicate runtime handoff field')
                result[k]=v
            return result
        return json.loads(raw,object_pairs_hook=unique)
    credentials=obj(credentials_path,credentials_sha256)
    if not isinstance(credentials,dict) or set(credentials)!=PRE_DEPLOY_FIELDS:
        raise ValueError('Pre-deployment inputs must not invent the runtime PostgreSQL password')
    if not isinstance(authorization_id,str) or not authorization_id.strip():raise ValueError('Independent execution authorization identity required')
    hosts=verify_inventory(obj(inventory_path,inventory_sha256))
    transport=obj(transport_path,transport_sha256)
    if (transport.get('environment')!=expected['id'] or transport.get('profile')!='rdi-reference'
        or transport.get('domain')!=expected['domain'] or transport.get('phase') not in ['deploy','reapply']
        or transport.get('clusters_checked')!=['main','observ'] or transport.get('kubernetes_nodes_checked')!=9
        or transport.get('host_identity_lock_sha256')!=lock_sha256
        or transport.get('inventory_sha256')!=inventory_sha256 or transport.get('execution_authorization_id')!=authorization_id):
        raise ValueError('Actual reference host-bootstrap result required')
    expiry=datetime.datetime.fromisoformat(transport['expires_at'].replace('Z','+00:00'))
    if expiry.tzinfo is None or not commands.now()<expiry<=commands.expiry:
        raise ValueError('Host handoff expired or exceeds the reviewed execution window')
    pins=reviewed_host_fingerprints(transport,[h['id'] for h in hosts.values()])
    if not pins or hosts[expected['id']+'-main-support-1']['id'] not in pins:
        raise ValueError('Authenticated main support-host identity required')
    record=transport['private_handoffs']['postgres_password']
    if not isinstance(record,dict) or set(record)!={'path','sha256'}:
        raise ValueError('Exact protected support PostgreSQL handoff required')
    raw=read_bound(record['path'],record['sha256'])
    if len(raw)>4096:raise ValueError('Oversized support password handoff')
    password=raw.decode().strip()
    if len(password)<32 or any(c.isspace() for c in password):raise ValueError('Actual support PostgreSQL password required')
    return {**credentials,'postgres_root_password':password}


def compile_external(config, credentials, global_data, cache, lock):
    if isinstance(config, dict) and config.get('profile') not in (None, 'rdi-reference'):
        from profile_external_inputs import compile_profile_external  # registered selection profiles only; review-only
        return compile_profile_external(config, credentials, global_data, cache, lock)
    validate_configuration(config)
    verify_sources()
    fields = PRE_DEPLOY_FIELDS | {'postgres_root_password'}
    if set(credentials) != fields or any(not isinstance(credentials[k], str) or len(credentials[k]) < 32 for k in fields - {'bootstrap', 'keycloak_client_secrets'}):
        raise ValueError('Explicit retained database and main IAM credentials required')
    from kit_environments import reference
    expected = reference()  # environment id and domain from sandbox-kit.config.json (D6)
    if config['environment'] != expected['id'] or config['domain'] != expected['domain']:
        raise ValueError('External bootstrap is scoped to the registered reference environment')
    from esignet_contract import mosip_captcha
    objects = resources(credentials['bootstrap'], global_data, mosip_captcha(config))
    dsf = yaml((SOURCE/'Helmsman/dsf/mosip-platform-java21/external-dsf.yaml').read_bytes())
    outputs = {}
    for name, reference in sorted(dsf['apps'].items(), key=lambda item: item[1]['priority']):
        if reference.get('enabled') is not True:
            continue
        matches = [c for c in lock['charts'] if any(u['layer'] == 'external' and u['release'] == name for u in c['uses'])]
        if len(matches) != 1:
            raise ValueError('External release does not have one locked package')
        chart = matches[0]; package = cache/chart['cache_filename']
        if hashlib.sha256(package.read_bytes()).hexdigest() != chart['sha256']:
            raise ValueError('External chart differs from locked bytes')
        source_values = yaml((SOURCE/reference['valuesFile'].replace('$WORKDIR/', 'Helmsman/')).read_bytes()) if reference.get('valuesFile') else {}
        values, sets, changes = compile_inputs(config, name, source_values, reference.get('set', {}), package, lock)
        if name == 'postgres-init':
            sets['dbUserPasswords.dbuserPassword'] = credentials['dbuser_password']
        elif name == 'keycloak':
            values.setdefault('auth', {}).update(adminPassword=credentials['keycloak_admin_password'], managementPassword=credentials['keycloak_management_password'])
            values.setdefault('postgresql', {}).setdefault('auth', {}).update(password=credentials['keycloak_database_password'], postgresPassword=credentials['keycloak_postgres_admin_password'])
        elif name == 'keycloak-init':
            with tarfile.open(package) as archive:
                defaults = yaml(archive.extractfile('keycloak-init/values.yaml').read())
            from build_reference_iam_contract import client_secret_names
            secrets = credentials['keycloak_client_secrets']
            if not isinstance(secrets, dict) or set(secrets) != set(client_secret_names(defaults, lock)) or any(not isinstance(value, str) or len(value) < 32 for value in secrets.values()):
                raise ValueError('Retain every declared Keycloak client secret explicitly')
            values['clientSecrets'] = [{'name': name, 'secret': secrets[name]} for name in client_secret_names(defaults, lock)]
        elif name == 'minio':
            values['auth'] = {'rootUser': credentials['bootstrap']['minio_root_user'], 'rootPassword': credentials['bootstrap']['minio_root_password']}
        outputs[name] = {'values': values, 'sets': sets}
    if len(outputs) != 15:
        raise ValueError('External release selection changed')
    outputs['bootstrap'] = {'resources': objects}
    outputs['postgres-credential'] = {'password': credentials['postgres_root_password']}
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['configuration', 'credentials', 'global-input', 'cache', 'lock', 'output']:
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    if args.credentials.stat().st_mode & 0o077:
        raise ValueError('Credential input must be private')
    inputs = compile_external(json.loads(args.configuration.read_bytes()), json.loads(args.credentials.read_bytes()),
                              json.loads(args.global_input.read_bytes()), args.cache, json.loads(args.lock.read_bytes()))
    args.output.mkdir(parents=True, mode=0o700, exist_ok=True)
    if args.output.stat().st_mode & 0o077:
        raise ValueError('Private output directory required')
    records = {}
    for name, value in inputs.items():
        target = args.output/(name+'.json')
        with open(target, 'x', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
            stream.write(json.dumps(value, indent=2)+'\n')
        records[name] = {'path': str(target.resolve()), 'sha256': hashlib.sha256(target.read_bytes()).hexdigest()}
    print(json.dumps({'inputs': records, 'runtime_accepted': False}))


if __name__ == '__main__': main()

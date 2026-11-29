#!/usr/bin/env python3
"""Compile external-layer inputs for a selection profile (review only; deployment stays gated).

Reached only through build_external_inputs.compile_external when the
configuration profile is a registered selection profile; rdi-reference keeps
the existing path. Differences from the reference compile, each driven by
profile data:

  - only the kept external releases are compiled (no ClamAV, ActiveMQ, Kafka UI,
    landing page or Kafka UI routing);
  - Kafka takes the selection's external_values (one broker, one ZooKeeper,
    replication factors 1);
  - postgres-init creates only the selection's databases.keep list;
  - bootstrap holds the reference's six objects for the configured environment and
    domain, so the reference external-bootstrap module is reused unchanged; the
    selection's stubs (the ActiveMQ share ConfigMap and Secret config-server reads)
    are a separate `stubs` input with their declared inert values;
  - the size (the profile default unless given) adds its resolved workload
    values for external releases, under explicit configuration values.
Like the reference, it takes the base lock: the eSignet capability follows the lock.
"""
import argparse
import base64
import copy
import hashlib
import json
import tarfile
from pathlib import Path

from build_external_bootstrap import CAPTCHA_KEYS
from build_external_inputs import PRE_DEPLOY_FIELDS, SOURCE, verify_sources
from build_kit_values import compile_inputs, validate_configuration
from collect_upstream_charts import yaml
from profile_mosip_inputs import merged_workload_values
from profile_selection import for_environment, kept, kept_databases, load, selection_profiles
from profile_sizes import settings

EXTERNAL_OWNER = 'external'


def external_releases(selection):
    return [c for c in kept(selection, 'external') if c['owner'] == EXTERNAL_OWNER and c['kind'] in ('service', 'initializer', 'routing')]


def bootstrap_objects(config, credentials, global_data, selection):
    """The reference's six bootstrap objects for the configured environment and domain, and the declared stubs, as (bootstrap, stubs)."""
    verify_sources()
    expected = {'minio_root_user', 'minio_root_password', 's3_pretext_value', 'captcha'}
    if set(credentials) != expected or set(credentials['captcha']) != set(CAPTCHA_KEYS):
        raise ValueError('Explicit S3 and all six CAPTCHA credential fields required')
    if not isinstance(credentials['minio_root_user'], str) or not credentials['minio_root_user'] or not isinstance(credentials['minio_root_password'], str) or len(credentials['minio_root_password']) < 32:
        raise ValueError('Retained Minio credential values required')
    if not isinstance(credentials['s3_pretext_value'], str) or any(not isinstance(v, str) for v in credentials['captcha'].values()):
        raise ValueError('CAPTCHA values must be text')
    # A selection profile never runs MOSIP CAPTCHA (pre-registration's only caller is excluded, or its override stays off), so the
    # mosip-captcha Secret carries explicitly empty values: the pods that read its keys need them to exist, nothing validates them.
    if any(credentials['captcha'].values()):
        raise ValueError('CAPTCHA is off: the keys must be explicitly empty, not real or placeholder values')
    if not isinstance(global_data, dict) or global_data.get('installation-domain') != config['domain']:
        raise ValueError('Compiled global data for the configured domain required')
    labels = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': config['environment'] + '-sandbox-kit'}

    def obj(kind, namespace, name, data):
        value = {'apiVersion': 'v1', 'kind': kind, 'metadata': {'name': name, 'namespace': namespace, 'labels': copy.deepcopy(labels)}}
        value['data'] = {k: base64.b64encode(v.encode()).decode() for k, v in data.items()} if kind == 'Secret' else data
        if kind == 'Secret':
            value['type'] = 'Opaque'
        return value
    objects = [
        obj('ConfigMap', 's3', 's3', {'s3-user-key': credentials['minio_root_user'], 's3-region': ''}),
        obj('Secret', 's3', 's3', {'s3-user-secret': credentials['minio_root_password'], 's3-pretext-value': credentials['s3_pretext_value']}),
        obj('Secret', 'captcha', 'mosip-captcha', credentials['captcha']),
        # Same object set as the reference bootstrap: the landing-page namespace holds only this ConfigMap here (no release).
        obj('ConfigMap', 'landing-page', 'global', copy.deepcopy(global_data)),
        obj('ConfigMap', 'msg-gateways', 'msg-gateway', {'smtp-host': 'mock-smtp.mock-smtp', 'sms-host': 'mock-smtp.mock-smtp', 'smtp-port': '8025', 'sms-port': '8080', 'smtp-username': '', 'sms-username': ''}),
        obj('Secret', 'msg-gateways', 'msg-gateway', {'smtp-secret': "''", 'sms-secret': "''", 'sms-authkey': 'authkey'}),
    ]
    stubs = []
    for key, values in sorted(selection['stub_values'].items()):
        kind, namespace, name = key.split('/')
        stubs.append(obj(kind, namespace, name, dict(values)))
    return objects, stubs


def compile_profile_external(config, credentials, global_data, cache, lock, selection=None, size=None, environment=None):
    profile = config.get('profile') if isinstance(config, dict) else None
    if profile not in selection_profiles():
        raise ValueError('Hackathon deployment/value compilation is gated')
    validate_configuration(config, (profile,))
    from profile_mosip_inputs import resolve_environment
    environment = resolve_environment(config, environment)
    # As in the reference, the external layer compiles against the base lock with eSignet off:
    # eSignet adds its IAM entries through its own initializer, not keycloak-init.
    from esignet_contract import scope
    config = dict(config, capabilities={'esignet': {'enabled': scope(lock)}})
    verify_sources()
    fields = PRE_DEPLOY_FIELDS | {'postgres_root_password'}
    if set(credentials) != fields or any(not isinstance(credentials[k], str) or len(credentials[k]) < 32 for k in fields - {'bootstrap', 'keycloak_client_secrets'}):
        raise ValueError('Explicit retained database and main IAM credentials required')
    selection = selection or for_environment(environment)
    wanted = {c['name'] for c in external_releases(selection)}
    _, _, size_values = settings(profile, size)
    config = dict(config, workload_values=merged_workload_values(size_values, config['workload_values'], wanted | {c['name'] for c in kept(selection)}))
    objects, stubs = bootstrap_objects(config, credentials['bootstrap'], global_data, selection)
    dsf = yaml((SOURCE / 'Helmsman/dsf/mosip-platform-java21/external-dsf.yaml').read_bytes())
    outputs = {}
    for name, reference in sorted(dsf['apps'].items(), key=lambda item: item[1]['priority']):
        if reference.get('enabled') is not True or name not in wanted:
            continue
        matches = [c for c in lock['charts'] if any(u['layer'] == 'external' and u['release'] == name for u in c['uses'])]
        if len(matches) != 1:
            raise ValueError('External release does not have one locked package')
        chart = matches[0]
        package = cache / chart['cache_filename']
        if hashlib.sha256(package.read_bytes()).hexdigest() != chart['sha256']:
            raise ValueError('External chart differs from locked bytes')
        source_values = yaml((SOURCE / reference['valuesFile'].replace('$WORKDIR/', 'Helmsman/')).read_bytes()) if reference.get('valuesFile') else {}
        overrides = dict(reference.get('set', {}))
        if name == 'kafka':
            extra = {k: v for k, v in selection['external_values'].get('kafka', {}).items() if k != 'why'}
            missing = set(extra) - set(overrides)
            if missing:
                raise ValueError('Kafka selection values must replace pinned settings, not invent new ones: %s' % sorted(missing))
            overrides.update(extra)
        if name == 'postgres-init':
            created = {key.split('.')[1] for key in overrides if key.startswith('databases.') and key.endswith('.enabled')}
            keep = set(kept_databases(selection))
            if not keep <= created:
                raise ValueError('Kept databases missing from the pinned postgres-init: %s' % sorted(keep - created))
            for db in created:
                overrides['databases.%s.enabled' % db] = 'true' if db in keep else 'false'
        values, sets, changes = compile_inputs(config, name, source_values, overrides, package, lock, (profile,))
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
            values['clientSecrets'] = [{'name': secret, 'secret': secrets[secret]} for secret in client_secret_names(defaults, lock)]
        elif name == 'minio':
            values['auth'] = {'rootUser': credentials['bootstrap']['minio_root_user'], 'rootPassword': credentials['bootstrap']['minio_root_password']}
        outputs[name] = {'values': values, 'sets': sets}
    if set(outputs) != wanted:
        raise ValueError('Selected external releases not compiled: %s' % sorted(wanted - set(outputs)))
    outputs['bootstrap'] = {'resources': objects}
    outputs['stubs'] = {'resources': stubs}
    outputs['postgres-credential'] = {'password': credentials['postgres_root_password']}
    return outputs


def main():
    """Offline fixture inputs for local plans: placeholder credentials, never real values."""
    from profile_platform_inputs import compile_profile_platform, write_inputs
    from profile_render import offline_config, offline_external_credentials
    from profile_selection import KIT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True, help='a selection-profile environment declared in sandbox-kit.config.json')
    parser.add_argument('--size', help='size tier (default: the environment size)')
    parser.add_argument('--cache', type=Path, default=KIT / 'private/upstream-artifacts')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--offline-fixture', action='store_true', help='placeholder credentials for local plans')
    args = parser.parse_args()
    if not args.offline_fixture:
        parser.error('only --offline-fixture inputs are produced locally; live inputs need the protected credentials')
    from kit_environments import environment
    lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
    config = offline_config(args.environment)
    size = args.size or environment(args.environment)['size']
    global_data = compile_profile_platform(config, args.cache, lock, size)['global']
    outputs = compile_profile_external(config, offline_external_credentials(lock, args.cache), global_data, args.cache, lock, size=size)
    print(json.dumps({'environment': args.environment, 'inputs': write_inputs(outputs, args.output), 'runtime_accepted': False}, indent=1))


if __name__ == '__main__':
    main()

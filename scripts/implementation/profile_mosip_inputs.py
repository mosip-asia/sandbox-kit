#!/usr/bin/env python3
"""Compile MOSIP inputs for a selection profile (review only; deployment stays gated).

Reached only through build_mosip_inputs.compile_mosip when the configuration
profile is a registered selection profile; rdi-reference keeps the existing
path. Differences from the reference compile, each driven by profile data:

  - only the kept module releases (plus the retained conf-secrets owner) are compiled;
  - environment and domain come from the configuration, never from literals;
  - the eSignet capability must match the selection: on when it keeps eSignet,
    so config-server serves the eSignet host from the first apply and IDA starts
    with it (no IDA restart after integration), off when it does not;
  - the onboarder modules are set exactly as the selection lists them;
  - selection config_overrides become config-server override environment entries;
  - the size (the profile default unless given) adds its resolved workload values,
    under any explicit configuration workload values, and a "cap" size rewrites
    -Xms and -Xmx in each release's additionalResources.javaOpts;
  - the environment comes from sandbox-kit.config.json: its domain must match the
    configuration, and its esignet.captcha setting drives config-server's eSignet
    captcha override (see profile_esignet_inputs.py).
"""
import copy
import re

from build_kit_values import compile_inputs, validate_configuration
from build_mosip_inputs import conf_secret_names, package, selection as reference_selection, sources, validate_conf_secrets
from collect_upstream_charts import yaml
from profile_selection import for_environment, kept_names, load, module_components, selection_profiles
from profile_sizes import chart_java_opts, heap_for, rewrite_java_opts, settings

CAPTCHA_OVERRIDE = 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_MOSIP_ESIGNET_CAPTCHA_REQUIRED_ESIGNET_OVERRIDE'

OVERRIDE_KEY = re.compile(r'^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*)+$')


def override_entries(overrides):
    """Selection config_overrides as Spring Cloud Config Server override environment entries."""
    entries = []
    for key, row in sorted(overrides.items()):
        if not OVERRIDE_KEY.match(key) or not isinstance(row, dict) or not isinstance(row.get('value'), str) or not row.get('why'):
            raise ValueError('Config override needs a dotted lower-case key, a text value and a reason: ' + key)
        entries.append({'name': 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_' + key.upper().replace('.', '_'), 'enabled': True, 'value': row['value']})
    return entries


def merged_workload_values(size_values, configured, kept):
    unsupported = set(configured) - kept
    if unsupported:
        raise ValueError('Workload overrides for releases outside the selection: %s' % sorted(unsupported))
    merged = {name: dict(rows) for name, rows in size_values.items() if name in kept}
    for name, rows in configured.items():
        merged.setdefault(name, {}).update(rows)
    return merged


def resolve_environment(config, environment=None):
    """The environment entry for this configuration; it must agree on profile and domain."""
    if environment is None:
        from kit_environments import environment as declared
        environment = declared(config['environment'])
    if environment['profile'] != config['profile'] or environment['domain'] != config['domain']:
        raise ValueError('Configuration differs from sandbox-kit.config.json for environment %s' % config['environment'])
    return environment


def compile_profile_mosip(config, credentials, cache, lock, selection=None, size=None, environment=None):
    profile = config.get('profile') if isinstance(config, dict) else None
    if profile not in selection_profiles():
        raise ValueError('Hackathon deployment/value compilation is gated')
    validate_configuration(config, (profile,))
    environment = resolve_environment(config, environment)
    selection = selection or for_environment(environment)
    wants_esignet = bool(kept_names(selection, 'esignet'))
    if config.get('capabilities', {}).get('esignet', {}).get('enabled', False) is not wants_esignet:
        raise ValueError('The esignet capability must be %s for profile %s' % ('enabled' if wants_esignet else 'disabled', profile))
    fields = {'conf_secrets', 'minio_root_user', 'minio_root_password'}
    if set(credentials) != fields or not isinstance(credentials['conf_secrets'], dict) or set(credentials['conf_secrets']) != set(conf_secret_names(lock, cache)):
        raise ValueError('Every retained conf-secrets value and shared S3 credential is required')
    validate_conf_secrets(credentials['conf_secrets'], lock, cache)
    if not isinstance(credentials['minio_root_user'], str) or not credentials['minio_root_user'] or not isinstance(credentials['minio_root_password'], str) or len(credentials['minio_root_password']) < 32:
        raise ValueError('Explicit retained shared S3 credentials required')
    kept = {c['name'] for c in module_components(selection)}
    pinned = reference_selection()
    unknown = kept - set(pinned)
    if unknown:
        raise ValueError('Selected releases missing from the pinned Infra selection: %s' % sorted(unknown))
    size_name, size_policy, size_values = settings(profile, size)
    config = dict(config, workload_values=merged_workload_values(size_values, config['workload_values'], kept))
    files = sources()
    output = {'conf-secrets': {'data': credentials['conf_secrets']}}
    for name, reference in pinned.items():
        if name not in kept:
            continue
        row, path = package(lock, cache, name)
        if row['version'] != str(reference['version']):
            raise ValueError('Application version differs from pinned Infra selection')
        values = yaml(files[reference['valuesFile'].replace('$WORKDIR/', 'Helmsman/')]) if reference.get('valuesFile') else {}
        values, sets, changes = compile_inputs(config, name, values, reference.get('set', {}), path, lock, (profile,))
        if name == 'masterdata-loader':
            pin = next(r for r in lock['resolved_config_data_sources'] if r['purpose'] == 'masterdata-loader')
            sets.update(mosipDataGithubBranch=pin['commit'], mosipDataGithubRepo=pin['repository'])
        if name == 'partner-onboarder':
            sets['onboarding.configmaps.s3.s3-user-key'] = credentials['minio_root_user']
            sets['onboarding.secrets.s3.s3-user-secret'] = credentials['minio_root_password']
            modules = selection['onboarder_modules']
            order = [sets.get('onboarding.modules[%d].name' % i) for i in range(len(modules))]
            if order != list(modules) or 'onboarding.modules[%d].name' % len(modules) in sets:
                raise ValueError('Pinned onboarder module order differs from the selection; review the module settings')
            for index, module in enumerate(modules):
                sets['onboarding.modules[%d].enabled' % index] = modules[module]
        if name == 'config-server':
            values = copy.deepcopy(values)
            present = {entry['name'] for entry in values['extraEnvVars']}
            for entry in override_entries(selection['config_overrides']):
                if entry['name'] in present:
                    raise ValueError('Config override already set by the reference compile: ' + entry['name'])
                values['extraEnvVars'].append(entry)
            if wants_esignet:
                from profile_esignet_inputs import captcha_policy
                found = [e for key in ('envVariables', 'extraEnvVars') for e in values.get(key, []) if e.get('name') == CAPTCHA_OVERRIDE]
                if len(found) != 1:
                    raise ValueError('Pinned config-server values changed; review the eSignet captcha override')
                found[0].update(enabled=True, value=captcha_policy(environment['esignet']['captcha']))
        heap = heap_for(size_policy, name)
        if heap is not None:
            opts = (values.get('additionalResources') or {}).get('javaOpts') or chart_java_opts(path)
            if opts is not None:
                sets['additionalResources.javaOpts'] = rewrite_java_opts(opts, heap)
        output[name] = {'values': values, 'sets': sets}
    missing = kept - set(output)
    if missing:
        raise ValueError('Selected releases not compiled: %s' % sorted(missing))
    return output

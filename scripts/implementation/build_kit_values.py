#!/usr/bin/env python3
"""Compile pinned Infra reference inputs into private Kit Helm inputs.

Does not deploy or authorize a deployment group. All input/source/overlay bytes
must additionally be bound by the future group verification record.
"""
import copy
import json
import re
import shlex
import tarfile
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'operations'))
from esignet_contract import capability, assert_configuration, integration_json, mosip_captcha, declares_mosip_captcha

from collect_upstream_charts import yaml

# Pinned config defaults for excluded eSignet/PMS/Resident OIDC flows.
ESIGNET_DISABLED_PROPERTIES = [
    'mosip.esignet.service.url',
] + ['mosip.pms.esignet.' + suffix for suffix in [
    'claims-mapping-file-url', 'amr-acr-mapping-file-url', 'oidc-client-create-url',
    'oidc-client-update-url', 'oauth-client-create-url', 'oauth-client-update-url', 'config-url',
]]


def exclusion_json(domain):
    overrides = {'[' + key + ']': '' for key in ESIGNET_DISABLED_PROPERTIES}
    overrides['[mosip.ida.allowed.domain.uris]'] = 'https://api-internal.' + domain
    return json.dumps({'spring': {'cloud': {'config': {'server': {'overrides': overrides}}}}}, sort_keys=True)


def is_exclusion_json(value):
    try:
        overrides = json.loads(value)['spring']['cloud']['config']['server']['overrides']
        expected = {'[' + key + ']' for key in ESIGNET_DISABLED_PROPERTIES}
        uri = overrides['[mosip.ida.allowed.domain.uris]']
        return (set(overrides) == expected | {'[mosip.ida.allowed.domain.uris]'} and
                all(overrides[key] == '' for key in expected) and
                re.fullmatch(r'https://api-internal\.[a-z0-9.-]+', uri) is not None and
                'esignet' not in uri.lower() and
                json.loads(value) == json.loads(exclusion_json(uri.removeprefix('https://api-internal.'))))
    except (ValueError, KeyError, TypeError):
        return False


def validate_configuration(config, profiles=('rdi-reference',)):
    # Only the reviewed selection-profile compiler passes its own profile; every other caller keeps the gate.
    if set(config) - {'capabilities'} != {'profile', 'environment', 'domain', 'cluster_id', 'workload_values', 'offline_fixture'}:
        raise ValueError('Unexpected or missing Kit value configuration fields')
    capability(config)
    if config['profile'] not in profiles:
        raise ValueError('Hackathon deployment/value compilation is gated')
    if not re.fullmatch(r'[a-z][a-z0-9-]{1,39}', config['environment']):
        raise ValueError('Invalid environment name')
    if len(config['domain']) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                                             for label in config['domain'].split('.')):
        raise ValueError('Invalid domain')
    if not isinstance(config['offline_fixture'], bool):
        raise ValueError('Explicit fixture status is required')
    if config['cluster_id'] is not None and not re.fullmatch('[A-Za-z0-9-]+', config['cluster_id']):
        raise ValueError('Invalid runtime cluster ID')


def compile_inputs(config, release, source_values, overrides, chart_package, lock, profiles=('rdi-reference',)):
    validate_configuration(config, profiles)
    esignet = assert_configuration(config, lock)
    values = copy.deepcopy(source_values or {})
    sets = copy.deepcopy(overrides or {})
    replacements = {'env_name': config['environment'], 'domain_name': config['domain'],
                    'CLUSTER_ID': config['cluster_id']}
    for key, value in sets.items():
        if isinstance(value, str):
            def replace(match):
                name = match[1] or match[2]
                if name not in replacements or replacements[name] is None:
                    raise ValueError('Unresolved runtime input: ' + name)
                return replacements[name]
            sets[key] = re.sub(r'\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)', replace, value)
    changes = []
    if release == 'regclient':
        # The native Java 21 artifact image omits this older client's Java 11 ZIP.
        # Change only that download in the digest-bound native startup script.
        if values.get('command') or values.get('args'):
            raise ValueError('Existing registration client command requires a reviewed merge')
        archive = 'zulu11.41.23-ca-fx-jre11.0.8-win_x64.zip'
        digest = 'fda266e6cce0a00d0cdb796d8908d1b793c255fe7adce11021d02ab6e68d0a9f'
        source = '2386f14bdffb8cf6bffe0048f598c0627a15dd1cb7720c8762ad21d45c630db8'
        match = 'wget "${artifactory_url}/artifactory/libs-release-local/'+archive+'"'
        download = 'wget "https://cdn.azul.com/zulu/bin/'+archive+'" -O "${work_dir}/'+archive+'"'
        check = 'printf "%s  %s\\n" '+digest+' "${work_dir}/'+archive+'" | sha256sum -c -'
        program = 'index($0, '+json.dumps(match)+') == 1 {print '+json.dumps(download)+'; print '+json.dumps(check)+'; next} {print}'
        script = 'set -eu\nprintf "%s  %s\\n" '+source+' configure.sh | sha256sum -c -\nawk '+shlex.quote(program)+' configure.sh > /tmp/kit-configure.sh\nexec /bin/bash /tmp/kit-configure.sh\n'
        values.update(command=['/bin/sh', '-ec'], args=[script])
        changes.append('checksum_verified_native_regclient_java11_download')
    if release == 'kafka-ui':
        correction = lock['approved_corrections']['kafka-ui']
        sets = {key: value for key, value in sets.items() if not key.startswith(correction['remove_set_key_prefix'])}
        changes.append('approved_absent_connector_set_removal')
    if release == 'config-server':
        source = next(row for row in lock['resolved_config_data_sources'] if row['purpose'] == 'config-server')
        repos = values['spring_profiles']['spring_compositeRepos']
        if len(repos) != 1 or repos[0]['uri'].removesuffix('.git') != source['repository']:
            raise ValueError('Unexpected configuration repository topology')
        repos[0]['version'] = source['commit']
        # Native overlay has only resident-default.properties. These IAM key
        # names are shared by other apps, so a global override would break core.
        native = copy.deepcopy(repos[0])
        native.update(type='native', uri='')
        repos.insert(0, native)
        # Keep the existing configuration list, with only eSignet-specific
        # environment entries disabled. This alone does not sanitize repo values.
        with tarfile.open(chart_package) as archive:
            default = yaml(archive.extractfile('config-server/values.yaml').read())
        for key in ['envVariables', 'extraEnvVars']:
            entries = copy.deepcopy(values.get(key, default.get(key, [])))
            for entry in entries:
                if 'esignet' in json.dumps(entry).lower() and not esignet:
                    entry['enabled'] = False
                if esignet and entry['name'] == 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_MOSIP_ESIGNET_HOST':
                    # Existing deployments removed this key from the shared
                    # global ConfigMap. Supply the reviewed host as a literal
                    # below rather than require a platform-state mutation.
                    entry['enabled'] = False
            values[key] = entries
        if esignet:
            values['extraEnvVars'].append({'name': 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_MOSIP_ESIGNET_HOST',
                                          'enabled': True, 'value': 'esignet.' + config['domain']})
        if any(entry['name'] == 'SPRING_APPLICATION_JSON' for entry in values['extraEnvVars']):
            raise ValueError('Existing Spring JSON requires a reviewed merge')
        values['extraEnvVars'].append({'name': 'SPRING_APPLICATION_JSON', 'enabled': True,
                                       'value': integration_json(config['domain']) if esignet else exclusion_json(config['domain'])})
        values['extraEnvVars'].append({'name': 'SPRING_CLOUD_CONFIG_SERVER_COMPOSITE_0_SEARCH_LOCATIONS',
                                       'enabled': True, 'value': 'file:/kit-resident-config'})
        # resident-setup.sh supplies this empty OIDC placeholder before startup.
        # Keep it in the config-server owner, including when eSignet is excluded.
        values['extraEnvVars'].append({'name': 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_RESIDENT_OIDC_CLIENTID',
                                       'enabled': True, 'value': ''})
        changes.append('retain_native_resident_oidc_placeholder')
        # All pinned backend issuers use Main IAM except resident's eSignet
        # override. Restore the shared native issuer while eSignet is excluded.
        values['extraEnvVars'].append({'name': 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_AUTH_SERVER_ADMIN_ISSUER_URI',
                                       'enabled': True,
                                       'value': 'https://iam.' + config['domain'] + '/auth/realms/'})
        changes.append('retain_main_iam_backend_issuer_with_esignet_excluded')
        changes.extend(['config_repository_exact_commit_label', 'enable_esignet_integration' if esignet else 'disable_esignet_environment_entries'])
        changes.append('scope_resident_iam_exclusion_to_native_resident_overlay')
        changes.append('clear_esignet_specific_endpoints_and_remove_esignet_ida_origin')
        if declares_mosip_captcha(config):
            # Pre-registration CAPTCHA is decided here, from the configuration, and never left to the upstream development default
            # (the pinned util values ship `..._CAPTCHA_ENABLE_OVERRIDE=false` enabled). Off: that override stays on, so the service skips
            # the check and the mosip-captcha Secret carries explicit empty values. On: the override is turned off, so the property keeps
            # its upstream value `true` and the real key pair is used. Exactly one entry must exist, or the pinned values have changed.
            name = 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_MOSIP_PREREGISTRATION_CAPTCHA_ENABLE_OVERRIDE'
            found = [e for key in ('envVariables', 'extraEnvVars') for e in values.get(key, []) if e.get('name') == name]
            if len(found) != 1:
                raise ValueError('Pinned config-server values changed; review the pre-registration captcha override')
            found[0].update(value='false', enabled=not mosip_captcha(config))
            changes.append('mosip_prereg_captcha_enabled' if mosip_captcha(config) else 'mosip_prereg_captcha_disabled')
    if release == 'landing-page' and not esignet:
        # The package's default HTML has an unconditional eSignet card. Use its
        # existing custom-index interface, preserving all other HTML bytes.
        with tarfile.open(chart_package) as archive:
            html = archive.extractfile('landing-page/default-index.html').read().decode()
        html, count = re.subn(r'<a href="https://\{\{ \.Values\.landing\.esignet \}\}">.*?</a>', '', html, flags=re.S)
        if count != 1 or 'esignet' in html.lower():
            raise ValueError('Unexpected landing HTML; exclusion requires a fresh review')
        values.update(indexFile='', customindexFile=html)
        sets.pop('landing.esignet', None)
        changes.append('remove_only_esignet_card_through_custom_index_values')
    for key, value in config['workload_values'].get(release, {}).items():
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.]*', key) or not re.search(r'\.(requests|limits)\.(cpu|memory)$|\.(initialDelaySeconds|periodSeconds|timeoutSeconds|failureThreshold)$', key):
            raise ValueError('Unreviewed workload override path')
        sets[key] = value
    return values, sets, changes

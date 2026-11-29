"""Shared optional capability contract. Importing this module has no side effects."""
import re


DISABLED = {'deployment': False, 'integration': False}


def capability(configuration):
    capabilities = configuration.get('capabilities', {})
    if not isinstance(capabilities, dict) or set(capabilities) - {'esignet', 'mosip_captcha'}:
        raise ValueError('Unknown environment capability')
    value = capabilities.get('esignet', {'enabled': False})
    if not isinstance(value, dict) or set(value) != {'enabled'} or type(value['enabled']) is not bool:
        raise ValueError('esignet requires one explicit boolean enabled setting')
    mosip_captcha(configuration)             # validated with the others, so a malformed value never passes unnoticed
    return value['enabled']


def mosip_captcha(configuration):
    """Whether MOSIP pre-registration CAPTCHA is on. Off unless the configuration states `mosip_captcha: {enabled: true}`."""
    value = configuration.get('capabilities', {}).get('mosip_captcha', {'enabled': False})
    if not isinstance(value, dict) or set(value) != {'enabled'} or type(value['enabled']) is not bool:
        raise ValueError('mosip_captcha requires one explicit boolean enabled setting')
    return value['enabled']


def declares_mosip_captcha(configuration):
    """True when the configuration states the setting at all (the reference compile does; a selection compile does not)."""
    return 'mosip_captcha' in configuration.get('capabilities', {})


def scope(lock):
    value = lock.get('esignet')
    if value == DISABLED:
        return False
    if (not isinstance(value, dict) or set(value) != {'deployment', 'integration', 'backend', 'domain'} or
            value['deployment'] is not True or value['integration'] is not True or value['backend'] != 'ida' or
            not isinstance(value['domain'], str) or len(value['domain']) > 253 or
            not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*', value['domain'])):
        raise ValueError('Unsupported eSignet lock scope')
    return True


def assert_configuration(configuration, lock):
    enabled = capability(configuration)
    if enabled != scope(lock):
        raise ValueError('Capability configuration differs from the reviewed artifact lock')
    if enabled and configuration['domain'] != lock['esignet']['domain']:
        raise ValueError('eSignet artifact lock belongs to another environment domain')
    return enabled


def integration_json(domain):
    import json
    return json.dumps({'spring': {'cloud': {'config': {'server': {'overrides': {
        '[mosip.esignet.service.url]': 'http://esignet.esignet',
        # eSignet 1.4.1 signs tokens with issuer-id (public URL plus servlet path) while
        # discovery advertises the public URL; strict relying parties need one issuer.
        '[mosip.esignet.discovery.issuer-id]': 'https://esignet.' + domain,
        '[mosip.ida.allowed.domain.uris]': 'https://api-internal.' + domain + ',https://esignet.' + domain,
    }}}}}}, sort_keys=True)


def is_integration_json(value, lock):
    import json
    try:
        return scope(lock) and json.loads(value) == json.loads(integration_json(lock['esignet']['domain']))
    except (ValueError, TypeError):
        return False


def verify_extension(lock, baseline):
    """An optional bundle may append eSignet uses, never rewrite baseline pins."""
    if not scope(lock) or lock.get('sources') != baseline.get('sources'):
        raise ValueError('An IDA-backed extension of the current source lock is required')
    old = {r['sha256']: r for r in baseline['charts']}
    new = {r['sha256']: r for r in lock['charts']}
    if len(new) != len(lock['charts']) or not old.keys() <= new.keys():
        raise ValueError('Baseline chart packages must remain unchanged')
    for digest, row in old.items():
        if any(new[digest].get(k) != v for k, v in row.items() if k != 'uses'):
            raise ValueError('Baseline package metadata changed')
        if not all(u in new[digest]['uses'] for u in row['uses']):
            raise ValueError('Baseline release ownership changed')
    for row in lock['charts']:
        previous = old.get(row['sha256'], {}).get('uses', [])
        if any(u not in previous and u.get('layer') != 'esignet' for u in row['uses']):
            raise ValueError('Only eSignet deployment entries may be appended')
    if lock['resolved_config_data_sources'][:-1] != baseline['resolved_config_data_sources']:
        raise ValueError('Existing source pins changed')
    source = lock['resolved_config_data_sources'][-1]
    if (source.get('purpose'), source.get('repository'), source.get('commit')) != (
            'esignet-schema:mosip_esignet', 'https://github.com/mosip/esignet', '4a1055b70c9c1c0ec764b92c9a02d38778d5f509'):
        raise ValueError('Unexpected eSignet schema source')
    for field in ['reference_image_manifests', 'foundation_vendor_image_manifests']:
        if not all(r in lock[field] for r in baseline[field]):
            raise ValueError('Existing image pins changed')

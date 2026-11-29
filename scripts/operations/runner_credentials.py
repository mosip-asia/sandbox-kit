"""Generate the established password subset for protected runner inputs.

This is a partial in-memory bundle, not complete deployable input. The caller
must atomically retain the entire bundle once per deployment generation and
reuse the stored winner; this function does not provide storage, authorization,
recovery, or validation of operator-supplied identity and external inputs.
Do not log its return value. It deliberately omits CAPTCHA, TLS, PostgreSQL
support-host handoff, SSH and SAML material pending their separate handling.
"""
import base64
import copy
import hashlib
import json
from pathlib import Path
import tarfile

from selection_credentials import token
from build_mosip_inputs import conf_secret_contracts, validate_conf_secrets
from build_reference_iam_contract import client_secret_names
from collect_upstream_charts import yaml
from validate_reference_production_inputs import OBS_FIELDS, _secret
from reference_credentials import merged as merge_external_credentials
from build_external_bootstrap import CAPTCHA_KEYS


_EXTERNAL_PASSWORDS = ('dbuser_password', 'keycloak_admin_password', 'keycloak_management_password',
                       'keycloak_database_password', 'keycloak_postgres_admin_password')


def _client_names(lock, cache):
    charts = [c for c in lock['charts'] if c['chart'] == 'keycloak-init']
    if len(charts) != 1 or charts[0]['status'] != 'package_verified':
        raise ValueError('One verified Keycloak init chart required')
    chart = charts[0]
    if chart['cache_filename'] != chart['sha256'] + '.tgz':
        raise ValueError('Keycloak chart must be content addressed')
    raw = (Path(cache) / chart['cache_filename']).read_bytes()
    if hashlib.sha256(raw).hexdigest() != chart['sha256']:
        raise ValueError('Keycloak init chart bytes changed')
    with tarfile.open(Path(cache) / chart['cache_filename']) as archive:
        values = yaml(archive.extractfile('keycloak-init/values.yaml').read())
    names = client_secret_names(values, lock)
    if not names or any(not isinstance(name, str) or not name for name in names) or len(set(names)) != len(names):
        raise ValueError('Invalid Keycloak client secret inventory')
    return names


def generate(lock, cache):
    """Generate the password subset, validated against the locked source.

    This allocates fresh values every time. Caller-side conditional storage is
    essential before use and must return the retained winner on a race.
    """
    cache = Path(cache)
    contracts = conf_secret_contracts(lock, cache)
    names = _client_names(lock, cache)
    minio_user = 'kit' + token(7).lower()
    minio_password = token()
    external = {name: token() for name in _EXTERNAL_PASSWORDS}
    external['bootstrap'] = {'minio_root_user': minio_user, 'minio_root_password': minio_password}
    external['keycloak_client_secrets'] = {name: token() for name in names}
    conf = {}
    for name, contract in sorted(contracts.items()):
        if contract['kind'] == 'alphanumeric':
            conf[name] = token(contract['length'])
        elif contract['kind'] == 'encoded_alphanumeric':
            conf[name] = base64.b64encode(token(contract['length']).encode()).decode()
        elif contract['kind'] == 'retained_password':
            conf[name] = token(max(40, contract['minimum_length']))
        else:
            raise ValueError('New source secret kind requires review')
    validate_conf_secrets(conf, lock, cache)
    observation = {name: token() for name in sorted(OBS_FIELDS)}
    admin_password = token()
    if not all(_secret(v) for v in observation.values()) or len(set(observation.values())) != len(OBS_FIELDS):
        raise ValueError('Invalid generated observation credentials')
    if not _secret(admin_password) or admin_password == observation['rancher_bootstrap_password']:
        raise ValueError('Invalid generated Rancher runtime credentials')
    return {
        'external_generated': external,
        'mosip': {'conf_secrets': conf, 'minio_root_user': minio_user, 'minio_root_password': minio_password},
        'observation': observation,
        'main_generated': {'keycloak_admin_password': observation['keycloak_admin_password']},
        'rancher_runtime': {'bootstrap_password': observation['rancher_bootstrap_password'], 'admin_password': admin_password},
        'prerequisites': {'grafana_admin_password': token()},
    }


def _validate_bundle(bundle, lock, cache):
    """Validate a retained bundle before any caller uses its values."""
    expected = {'external_generated', 'mosip', 'observation', 'main_generated',
                'rancher_runtime', 'prerequisites'}
    if not isinstance(bundle, dict) or set(bundle) != expected:
        raise ValueError('Stored runner credential bundle fields differ')
    external = bundle['external_generated']
    if not isinstance(external, dict) or set(external) != set(_EXTERNAL_PASSWORDS) | {'bootstrap', 'keycloak_client_secrets'}:
        raise ValueError('Stored external credential fields differ')
    if any(not isinstance(external[name], str) or not _secret(external[name]) for name in _EXTERNAL_PASSWORDS):
        raise ValueError('Stored external password is invalid')
    bootstrap = external['bootstrap']
    if (not isinstance(bootstrap, dict) or set(bootstrap) != {'minio_root_user', 'minio_root_password'}
            or not isinstance(bootstrap['minio_root_user'], str) or not bootstrap['minio_root_user']
            or not _secret(bootstrap['minio_root_password'])):
        raise ValueError('Stored MinIO credentials are invalid')
    clients = external['keycloak_client_secrets']
    if (not isinstance(clients, dict) or set(clients) != set(_client_names(lock, cache))
            or any(not _secret(value) for value in clients.values())):
        raise ValueError('Stored Keycloak client credentials differ from the locked chart')
    mosip = bundle['mosip']
    if not isinstance(mosip, dict) or set(mosip) != {'conf_secrets', 'minio_root_user', 'minio_root_password'}:
        raise ValueError('Stored MOSIP credentials differ')
    if (mosip['minio_root_user'] != bootstrap['minio_root_user']
            or mosip['minio_root_password'] != bootstrap['minio_root_password']):
        raise ValueError('Stored MOSIP and external MinIO credentials do not match')
    validate_conf_secrets(mosip['conf_secrets'], lock, cache)
    observation = bundle['observation']
    if (not isinstance(observation, dict) or set(observation) != OBS_FIELDS
            or not all(_secret(value) for value in observation.values())
            or len(set(observation.values())) != len(OBS_FIELDS)):
        raise ValueError('Stored Observation credentials are invalid')
    if bundle['main_generated'] != {'keycloak_admin_password': observation['keycloak_admin_password']}:
        raise ValueError('Stored Main credential alias differs')
    rancher = bundle['rancher_runtime']
    if (not isinstance(rancher, dict) or set(rancher) != {'bootstrap_password', 'admin_password'}
            or rancher['bootstrap_password'] != observation['rancher_bootstrap_password']
            or not _secret(rancher['admin_password'])
            or rancher['admin_password'] == rancher['bootstrap_password']):
        raise ValueError('Stored Rancher runtime credentials are invalid')
    prerequisites = bundle['prerequisites']
    if not isinstance(prerequisites, dict) or set(prerequisites) != {'grafana_admin_password'} or not _secret(prerequisites['grafana_admin_password']):
        raise ValueError('Stored prerequisite credentials are invalid')
    return bundle


def generate_and_retain(store, lock, cache):
    """Generate once, then return only the encrypted generation's stored winner.

    `store` is a ChainSecretStore for the already-authorized environment and
    deployment generation. One object keeps the cross-file aliases atomic.
    """
    cache = Path(cache)  # callers may pass a plain string; validation joins paths onto it
    proposed = generate(lock, cache)
    raw = (json.dumps(proposed, sort_keys=True, separators=(',', ':')) + '\n').encode()
    stored, version = store.create_or_read('runner-inputs', raw)
    try:
        retained = json.loads(stored)
    except (TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError('Stored runner credential bundle is not valid JSON') from exc
    _validate_bundle(retained, lock, cache)
    if not isinstance(version, str) or not version or version == 'null':
        raise ValueError('Stored runner credential version is invalid')
    return retained, version


def assemble_external(bundle, postgres_root_password, captcha_site_key,
                       captcha_secret_key, s3_pretext_value=''):
    """Assemble compiler-ready external credentials from stored and supplied inputs.

    CAPTCHA and the support-host PostgreSQL password must come from their
    protected runtime sources. The non-secret S3 pretext defaults to the
    existing empty value; inventing any credential is never a fallback.
    """
    if not isinstance(bundle, dict) or not isinstance(bundle.get('external_generated'), dict):
        raise ValueError('Retained generated external credentials required')
    if (not isinstance(captcha_site_key, str) or not captcha_site_key or
            not isinstance(captcha_secret_key, str) or not captcha_secret_key):
        raise ValueError('Both external CAPTCHA values are required')
    if not isinstance(s3_pretext_value, str):
        raise ValueError('S3 pretext value must be text')
    external = copy.deepcopy(bundle['external_generated'])
    bootstrap = external.get('bootstrap')
    if not isinstance(bootstrap, dict) or set(bootstrap) != {'minio_root_user', 'minio_root_password'}:
        raise ValueError('Retained generated MinIO credentials required')
    bootstrap['s3_pretext_value'] = s3_pretext_value
    bootstrap['captcha'] = {key: 'runtime-value-required' for key in CAPTCHA_KEYS}
    document, bootstrap = merge_external_credentials(
        external, postgres_root_password, captcha_site_key, captcha_secret_key)
    return document, bootstrap

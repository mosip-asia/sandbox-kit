#!/usr/bin/env python3
"""Read-only, values-free validation of retained reference inputs. Never deploys."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import shutil
import tarfile

from build_reference_preapply_manifest import REQUIRED, inspect_inputs

from kit_environments import reference_identity

DOMAIN = reference_identity()['domain']
OBS_FIELDS = {'rancher_bootstrap_password', 'keycloak_admin_password', 'keycloak_database_password',
              'postgres_admin_password', 'keycloak_management_password'}
ADMIN_FIELDS = {'keycloak_admin_user', 'keycloak_admin_password', 'admin_email', 'admin_firstname'}


def _json(root, name):
    raw = (root / REQUIRED[name]).read_bytes()
    if len(raw) > 1024 * 1024:
        raise ValueError('oversized_input')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate_json_key')
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError('object_required')
    return value


def _secret(value):
    return isinstance(value, str) and len(value) >= 32 and value.strip() == value


def openssl_binary():
    candidates = [shutil.which('openssl'), '/opt/homebrew/opt/openssl@3/bin/openssl', '/usr/local/opt/openssl@3/bin/openssl']
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            version = subprocess.run([candidate, 'version'], capture_output=True, timeout=5, check=False)
            if version.returncode == 0 and version.stdout.startswith(b'OpenSSL 3.'):
                return candidate
    raise ValueError('OpenSSL_3_required')


def _command(argv, data=None):
    if argv[0] == 'openssl':
        argv = [openssl_binary(), *argv[1:]]
    result = subprocess.run(argv, input=data, capture_output=True, timeout=15, check=False)
    if result.returncode:
        raise ValueError('certificate_or_key_check_failed')
    return result.stdout


def certificate_pair(certificate, key, hosts=()):
    """Check pairing, current validity and DNS coverage without emitting PEM bytes.

    Trust-chain and actual served-certificate acceptance remain live checks.
    The caller checks protected paths before calling this helper.
    """
    cert_pub = _command(['openssl', 'x509', '-in', str(certificate), '-pubkey', '-noout'])
    cert_der = _command(['openssl', 'pkey', '-pubin', '-outform', 'DER'], cert_pub)
    key_der = _command(['openssl', 'pkey', '-in', str(key), '-passin', 'pass:', '-pubout', '-outform', 'DER'])
    if cert_der != key_der:
        raise ValueError('certificate_key_mismatch')
    # verify checks both notBefore and notAfter; trust the supplied leaf solely
    # for this local validity check, not as a production trust decision.
    _command(['openssl', 'verify', '-CAfile', str(certificate), '-partial_chain', str(certificate)])
    _command(['openssl', 'x509', '-in', str(certificate), '-checkend', '86400', '-noout'])
    for host in hosts:
        _command(['openssl', 'verify', '-CAfile', str(certificate), '-partial_chain', '-verify_hostname', host, str(certificate)])
    return {'public_key_sha256': hashlib.sha256(cert_der).hexdigest(), 'valid_for_at_least_seconds': 86400,
            'checked_dns_names': list(hosts), 'trust_chain_accepted': False}


def audit(root):
    root = Path(root).absolute()
    rows = {r['name']: r for r in inspect_inputs(root)}
    results = []
    def check(name, dependencies, function):
        if any(rows[d]['status'] != 'present_protected' for d in dependencies):
            results.append({'check': name, 'status': 'blocked', 'reason': 'missing_or_unprotected_input'})
            return
        try:
            details = function()
            results.append({'check': name, 'status': 'passed', 'details': details or {}})
        except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError, tarfile.TarError, StopIteration):
            # Exceptions may contain a protected value. Only fixed reason codes escape.
            results.append({'check': name, 'status': 'failed', 'reason': 'invalid_protected_input'})
    def credentials():
        obs = _json(root, 'observation_credentials')
        admin = _json(root, 'main_credentials')
        prereq = _json(root, 'prerequisite_credentials')
        ext = _json(root, 'external_credentials')
        app = _json(root, 'mosip_credentials')
        if set(obs) != OBS_FIELDS or not all(_secret(v) for v in obs.values()) or len(set(obs.values())) != 5:
            raise ValueError('observation_credentials')
        if set(admin) != ADMIN_FIELDS or any(not isinstance(v, str) or not v.strip() for v in admin.values()):
            raise ValueError('admin_identity')
        if '@' not in admin['admin_email'] or admin['keycloak_admin_password'] != obs['keycloak_admin_password']:
            raise ValueError('observation_admin_binding')
        if set(prereq) != {'grafana_admin_password'} or not _secret(prereq['grafana_admin_password']):
            raise ValueError('grafana_credentials')
        from build_external_inputs import PRE_DEPLOY_FIELDS
        fields = PRE_DEPLOY_FIELDS
        if set(ext) != fields or not all(_secret(ext[k]) for k in fields - {'bootstrap', 'keycloak_client_secrets'}):
            raise ValueError('external_credentials')
        if not isinstance(ext['bootstrap'], dict) or not isinstance(ext['bootstrap'].get('captcha'), dict):
            raise ValueError('bootstrap_object_required')
        from build_external_bootstrap import resources
        from kit_environments import reference as reference_environment
        resources(ext['bootstrap'], {'installation-domain': DOMAIN}, reference_environment()['mosip_captcha'])
        if not isinstance(ext['keycloak_client_secrets'], dict) or not ext['keycloak_client_secrets'] or not all(_secret(v) for v in ext['keycloak_client_secrets'].values()):
            raise ValueError('client_secrets')
        if set(app) != {'conf_secrets', 'minio_root_user', 'minio_root_password'} or not isinstance(app['conf_secrets'], dict) or len(app['conf_secrets']) != 20 or not all(isinstance(v,str) and v for v in app['conf_secrets'].values()):
            raise ValueError('application_credentials')
        from build_mosip_inputs import conf_secret_names, validate_conf_secrets
        kit = Path(__file__).resolve().parents[2]
        lock = json.loads((kit / 'upstream-lock.json').read_bytes())
        cache = kit / 'private/upstream-artifacts'
        validate_conf_secrets(app['conf_secrets'],lock,cache)
        if set(app['conf_secrets']) != set(conf_secret_names(lock, cache)):
            raise ValueError('conf_secret_inventory')
        chart = next(c for c in lock['charts'] if c['chart'] == 'keycloak-init')
        package = cache / chart['cache_filename']
        if hashlib.sha256(package.read_bytes()).hexdigest() != chart['sha256']:
            raise ValueError('keycloak_chart_hash')
        from collect_upstream_charts import yaml
        with tarfile.open(package) as archive:
            defaults = yaml(archive.extractfile('keycloak-init/values.yaml').read())
        from build_reference_iam_contract import client_secret_names
        if set(ext['keycloak_client_secrets']) != set(client_secret_names(defaults, lock)):
            raise ValueError('keycloak_client_secret_inventory')
        if any(app[k] != ext['bootstrap'][k] for k in ('minio_root_user', 'minio_root_password')):
            raise ValueError('s3_credential_binding')
        return {'observation_admin_bound': True, 'minio_application_s3_bound': True,
                'captcha_fields_present': True, 'captcha_functionality_accepted': False,
                'chart_exact_secret_names_checked': True, 'runtime_postgres_password_bound': False}
    check('credential_consistency', ['observation_credentials', 'main_credentials', 'prerequisite_credentials',
                                   'external_credentials', 'mosip_credentials'], credentials)
    for prefix, hosts in [('main', ['api.' + DOMAIN, 'iam.' + DOMAIN, 'resident.' + DOMAIN, 'prereg.' + DOMAIN, 'admin.' + DOMAIN]),
                          ('observation', ['rancher.' + DOMAIN, 'iam-observ.' + DOMAIN]), ('saml_signing', [])]:
        cert_name = prefix + ('_certificate' if prefix == 'saml_signing' else '_tls_certificate')
        key_name = prefix + ('_private_key' if prefix == 'saml_signing' else '_tls_private_key')
        check(prefix + '_certificate_pair', [cert_name, key_name],
              lambda c=cert_name, k=key_name, h=hosts: certificate_pair(root / REQUIRED[c], root / REQUIRED[k], h))
    return {'schema_version': 1, 'checks': results, 'passed': all(r['status'] == 'passed' for r in results),
            'apply_authorized': False, 'runtime_accepted': False,
            'remaining_checks': ['execution review, Terraform configuration and egress semantics',
                                 'runtime support PostgreSQL password and Rancher API token binding', 'served TLS chain and CAPTCHA functionality']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--protected-root', type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.protected_root)
    print(json.dumps(result, indent=2))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())

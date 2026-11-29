#!/usr/bin/env python3
"""Generate the per-environment external service credentials for a selection environment.

The hackathon input compilers only emit placeholder fixtures. A live environment needs real
random secrets in the same shape as `offline_external_credentials`. This writes them to one
owner-only file, refuses to overwrite, never prints a value, and reports only a digest.
"""
import argparse
import json
import os
import secrets
import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import operation_scope
from reference_runtime import digest

KIT = Path(__file__).resolve().parents[2]
ALPHABET = string.ascii_letters + string.digits  # Safe in PostgreSQL URIs, Helm values and shell.
PASSWORDS = ('postgres_root_password', 'dbuser_password', 'keycloak_admin_password',
             'keycloak_management_password', 'keycloak_database_password', 'keycloak_postgres_admin_password')


def token(length=64):
    return ''.join(secrets.choice(ALPHABET) for _ in range(length))


def generate(environment, client_secret_names, captcha_keys):
    """Return fresh credentials. CAPTCHA is off for selection environments, so its entries are explicitly empty: a stated absence, not a placeholder."""
    if operation_scope(environment)['profile'] == 'rdi-reference':
        raise ValueError('The reference environment keeps its own protected credentials')
    names = sorted(client_secret_names)
    if not names or len(set(names)) != len(names):
        raise ValueError('Client secret names must be unique and non-empty')
    credentials = {name: token() for name in PASSWORDS}
    credentials['bootstrap'] = {'minio_root_user': 'kit' + token(7).lower(), 'minio_root_password': token(),
                                's3_pretext_value': '', 'captcha': {key: '' for key in captcha_keys}}
    credentials['keycloak_client_secrets'] = {name: token() for name in names}
    return credentials


def generate_mosip(environment, contracts, minio_root_user, minio_root_password):
    """Retained MOSIP application secrets in the source generator's formats (`conf_secret_contracts`).

    The shared S3 credential must be the one the platform stage already set for MinIO, so it is passed in.
    """
    import base64
    if operation_scope(environment)['profile'] == 'rdi-reference':
        raise ValueError('The reference environment keeps its own protected credentials')
    secrets_ = {}
    for name, contract in sorted(contracts.items()):
        if contract['kind'] == 'alphanumeric':
            secrets_[name] = token(contract['length'])
        elif contract['kind'] == 'encoded_alphanumeric':
            secrets_[name] = base64.b64encode(token(contract['length']).encode()).decode()
        elif contract['kind'] == 'retained_password':
            secrets_[name] = token(max(40, contract['minimum_length']))
        else:
            raise ValueError('New source secret kind requires review: ' + name)
    return {'conf_secrets': secrets_, 'minio_root_user': minio_root_user, 'minio_root_password': minio_root_password}


def shape_matches(credentials, fixture):
    """True when both have exactly the same keys at every level."""
    if isinstance(credentials, dict) != isinstance(fixture, dict):
        return False
    if isinstance(credentials, dict):
        return set(credentials) == set(fixture) and all(shape_matches(credentials[k], fixture[k]) for k in fixture)
    return True


def write(environment, output, client_secret_names, captcha_keys):
    credentials = generate(environment, client_secret_names, captcha_keys)
    raw = (json.dumps(credentials, indent=2, sort_keys=True) + '\n').encode()
    output = Path(output)
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    return digest(raw)


def main():
    from build_external_bootstrap import CAPTCHA_KEYS
    from build_reference_iam_contract import client_secret_names
    from collect_upstream_charts import yaml
    import tarfile
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--cache', type=Path, default=KIT / 'private/upstream-artifacts')
    parser.add_argument('--output', type=Path, required=True, help='new owner-only file; refused if it exists')
    args = parser.parse_args()
    lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
    chart = next(c for c in lock['charts'] if c['chart'] == 'keycloak-init' and any(u['layer'] == 'external' for u in c['uses']))
    with tarfile.open(args.cache / chart['cache_filename']) as archive:
        names = client_secret_names(yaml(archive.extractfile('keycloak-init/values.yaml').read()), lock)
    sha = write(args.environment, args.output, names, CAPTCHA_KEYS)
    print(json.dumps({'environment': args.environment, 'file': str(args.output), 'sha256': sha, 'client_secrets': len(names)}))


if __name__ == '__main__':
    main()

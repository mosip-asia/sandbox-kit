#!/usr/bin/env python3
"""Merge the retained external credentials with the run-time values the external compilers also need.

The compilers take two documents:
    build_external_bootstrap.py --credentials  the `bootstrap` section only (S3 values and the six CAPTCHA fields)
    build_external_inputs.py    --credentials  the whole document plus `postgres_root_password`

The retained `credentials/external.json` holds everything except the PostgreSQL root password, which belongs to the
freshly bootstrapped support host (the hosts run writes it). The CAPTCHA fields may be replaced from the one key pair
the workflow receives as ESIGNET_CAPTCHA_SITE_KEY and ESIGNET_CAPTCHA_SECRET_KEY (the same pair serves every
environment). Values are never printed; files are created with mode 0600 and never overwritten.
"""
import argparse
import copy
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_external_bootstrap import CAPTCHA_KEYS
from build_external_inputs import PRE_DEPLOY_FIELDS

BOOTSTRAP_FIELDS = {'captcha', 'minio_root_password', 'minio_root_user', 's3_pretext_value'}


def merged(external, postgres_root_password, captcha_site_key=None, captcha_secret_key=None, captcha_enabled=True):
    """The complete external credentials document and its bootstrap section, validated the way the compilers do.

    `captcha_enabled` is the environment's stated CAPTCHA state, as in `build_external_bootstrap.resources`: on needs all six fields
    supplied; off needs all six explicitly empty (a stated absence, which the chain writes), and a real or placeholder value while off is
    refused. Run 45039517657 failed at the platform review because this check demanded non-empty fields for an environment that states
    CAPTCHA off."""
    if not isinstance(external, dict) or set(external) != PRE_DEPLOY_FIELDS:
        raise ValueError('The retained external credentials differ from the expected fields')
    if type(captcha_enabled) is not bool:
        raise ValueError('The CAPTCHA state must be explicit')
    document = copy.deepcopy(external)
    bootstrap = document['bootstrap']
    if not isinstance(bootstrap, dict) or set(bootstrap) != BOOTSTRAP_FIELDS:
        raise ValueError('The bootstrap section differs from the expected fields')
    if (captcha_site_key is None) != (captcha_secret_key is None):
        raise ValueError('Supply both CAPTCHA keys or neither')
    if captcha_site_key is not None:
        bootstrap['captcha'] = {key: (captcha_site_key if key.endswith('site-key') else captcha_secret_key) for key in CAPTCHA_KEYS}
    captcha = bootstrap['captcha']
    if not isinstance(captcha, dict) or set(captcha) != set(CAPTCHA_KEYS) or any(not isinstance(v, str) for v in captcha.values()):
        raise ValueError('All six CAPTCHA fields are required, and no placeholder is invented')
    supplied = [bool(v) for v in captcha.values()]
    if captcha_enabled and not all(supplied):
        raise ValueError('All six CAPTCHA fields are required, and no placeholder is invented')
    if not captcha_enabled and any(supplied):
        raise ValueError('CAPTCHA is off: the keys must be explicitly empty, not real or placeholder values')
    if not isinstance(postgres_root_password, str) or len(postgres_root_password) < 32:
        raise ValueError('A retained PostgreSQL root password of at least 32 characters is required')
    document['postgres_root_password'] = postgres_root_password
    for key in set(document) - {'bootstrap', 'keycloak_client_secrets'}:
        if not isinstance(document[key], str) or len(document[key]) < 32:
            raise ValueError('Every retained password must be at least 32 characters: ' + key)
    return document, bootstrap


def write(path, document):
    raw = (json.dumps(document, indent=2) + '\n').encode()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--external', type=Path, required=True, help='the retained credentials/external.json')
    parser.add_argument('--postgres-password-file', type=Path, required=True, help='the support host password the hosts run wrote')
    parser.add_argument('--captcha-from-environment', action='store_true', help='use ESIGNET_CAPTCHA_SITE_KEY and ESIGNET_CAPTCHA_SECRET_KEY')
    parser.add_argument('--output', type=Path, required=True, help='new file: the complete document')
    parser.add_argument('--bootstrap-output', type=Path, required=True, help='new file: the bootstrap section')
    args = parser.parse_args()
    site = os.environ.get('ESIGNET_CAPTCHA_SITE_KEY') if args.captcha_from_environment else None
    secret = os.environ.get('ESIGNET_CAPTCHA_SECRET_KEY') if args.captcha_from_environment else None
    document, bootstrap = merged(json.loads(args.external.read_text()), args.postgres_password_file.read_text().strip(), site, secret)
    print(json.dumps({'document': {'path': str(args.output), 'sha256': write(args.output, document)},
                      'bootstrap': {'path': str(args.bootstrap_output), 'sha256': write(args.bootstrap_output, bootstrap)}}))


if __name__ == '__main__':
    main()

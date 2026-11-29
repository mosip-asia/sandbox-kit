"""Generate and retain the Rancher SAML signing pair once per deployment generation.

Mirrors runner_credentials: propose a pair, store it with a conditional write, and use only the stored winner so
a retry or recovery pass never changes a deployed key. The pair is returned to the caller and never printed.
"""
import json
import subprocess
import tempfile
from pathlib import Path

NAME = 'saml-signing'
DAYS = 3650


def _openssl(args, data=None):
    result = subprocess.run(['openssl', *args], input=data, capture_output=True, timeout=30)
    if result.returncode:
        raise ValueError('SAML signing pair operation failed')
    return result.stdout


def generate():
    """A fresh RSA-2048 self-signed pair; Rancher's SAML signer needs RSA."""
    with tempfile.TemporaryDirectory() as directory:
        key, cert = Path(directory, 'k.pem'), Path(directory, 'c.pem')
        _openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key), '-out', str(cert),
                  '-days', str(DAYS), '-subj', '/CN=rancher-saml-signing'])
        return {'certificate': cert.read_text(), 'private_key': key.read_text()}


def _validate(pair):
    if not isinstance(pair, dict) or set(pair) != {'certificate', 'private_key'}:
        raise ValueError('Stored SAML signing pair is malformed')
    cert, key = (pair[name].encode() if isinstance(pair[name], str) else b'' for name in ('certificate', 'private_key'))
    if _openssl(['x509', '-pubkey', '-noout'], cert) != _openssl(['pkey', '-pubout'], key):
        raise ValueError('Stored SAML signing key does not match its certificate')
    return pair


def generate_and_retain(store):
    """`store` is a ChainSecretStore for the owned generation. Returns the stored pair and its version."""
    raw = (json.dumps(generate(), sort_keys=True, separators=(',', ':')) + '\n').encode()
    stored, version = store.create_or_read(NAME, raw)
    try:
        pair = json.loads(stored)
    except (TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError('Stored SAML signing pair is not valid JSON') from exc
    if not isinstance(version, str) or not version or version == 'null':
        raise ValueError('Stored SAML signing version is invalid')
    return _validate(pair), version

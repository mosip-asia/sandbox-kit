#!/usr/bin/env python3
"""Compile four pinned Infra external hooks into repeatable resource inputs.

No Kubernetes API access. S3 credentials must be the same retained values passed
to Minio; this compiler does not discover or regenerate them. No secret is printed.
"""
import argparse
import base64
import copy
import hashlib
import json
import os
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
SOURCE = KIT / 'terraform/upstream/infra-external'
CAPTCHA_KEYS = [service + '-captcha-' + key for service in ['prereg', 'admin', 'resident'] for key in ['site-key', 'secret-key']]


def verify_sources(root=SOURCE):
    manifest = json.loads((root / 'source-manifest.json').read_bytes())
    if manifest['commit'] != '9b708fefbda9af5dd0b566317a2ce3b25d76dfe9':
        raise ValueError('Wrong external hook source revision')
    expected = {'Helmsman/hooks/' + name for name in ['s3-setup.sh', 'landing-page.sh', 'captcha-setup.sh', 'msg-gateways-setup.sh']}
    expected.update({'Helmsman/dsf/mosip-platform-java21/external-dsf.yaml', 'Helmsman/utils/keycloak-postgres-values.yaml'})
    if set(manifest['files_sha256']) != expected:
        raise ValueError('Unexpected external hook source set')
    for name, digest in manifest['files_sha256'].items():
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != digest:
            raise ValueError('Pinned external hook changed')


def resources(credentials, global_data, captcha_enabled=True):
    """`captcha_enabled` says which CAPTCHA state these credentials must be in: on needs every key supplied, off needs every key
    explicitly empty. A mixture, or a real key while off, is refused: an empty value is a stated absence, not a placeholder."""
    verify_sources()
    expected = {'minio_root_user', 'minio_root_password', 's3_pretext_value', 'captcha'}
    if set(credentials) != expected or set(credentials['captcha']) != set(CAPTCHA_KEYS):
        raise ValueError('Explicit S3 and all six CAPTCHA credential fields required')
    if not isinstance(credentials['minio_root_user'], str) or not credentials['minio_root_user'] or not isinstance(credentials['minio_root_password'], str) or len(credentials['minio_root_password']) < 32:
        raise ValueError('Retained Minio credential values required')
    if not isinstance(credentials['s3_pretext_value'], str) or any(not isinstance(v, str) for v in credentials['captcha'].values()):
        raise ValueError('CAPTCHA values must be text')
    if type(captcha_enabled) is not bool:
        raise ValueError('The CAPTCHA state must be explicit')
    supplied = [bool(v) for v in credentials['captcha'].values()]
    if captcha_enabled and not all(supplied):
        raise ValueError('CAPTCHA keys must be supplied; no invented functional credentials')
    if not captcha_enabled and any(supplied):
        raise ValueError('CAPTCHA is off: the keys must be explicitly empty, not real or placeholder values')
    from kit_environments import reference
    expected = reference()  # environment id and domain from sandbox-kit.config.json (D6)
    if not isinstance(global_data, dict) or not global_data or any(not isinstance(v, str) for v in global_data.values()) or global_data.get('installation-domain') != expected['domain']:
        raise ValueError('Compiled global data for the reviewed domain required')
    labels = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': expected['id'] + '-sandbox-kit'}
    def obj(kind, namespace, name, data):
        value = {'apiVersion': 'v1', 'kind': kind, 'metadata': {'name': name, 'namespace': namespace, 'labels': copy.deepcopy(labels)}}
        value['data'] = {k: base64.b64encode(v.encode()).decode() for k, v in data.items()} if kind == 'Secret' else data
        if kind == 'Secret':
            value['type'] = 'Opaque'
        return value
    return [
        obj('ConfigMap', 's3', 's3', {'s3-user-key': credentials['minio_root_user'], 's3-region': ''}),
        obj('Secret', 's3', 's3', {'s3-user-secret': credentials['minio_root_password'], 's3-pretext-value': credentials['s3_pretext_value']}),
        obj('Secret', 'captcha', 'mosip-captcha', credentials['captcha']),
        obj('ConfigMap', 'landing-page', 'global', copy.deepcopy(global_data)),
        obj('ConfigMap', 'msg-gateways', 'msg-gateway', {'smtp-host': 'mock-smtp.mock-smtp', 'sms-host': 'mock-smtp.mock-smtp', 'smtp-port': '8025', 'sms-port': '8080', 'smtp-username': '', 'sms-username': ''}),
        obj('Secret', 'msg-gateways', 'msg-gateway', {'smtp-secret': "''", 'sms-secret': "''", 'sms-authkey': 'authkey'}),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--credentials', type=Path, required=True)
    parser.add_argument('--captcha', choices=('on', 'off'), required=True, help='the CAPTCHA state the credentials must match')
    parser.add_argument('--global-input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.credentials.stat().st_mode & 0o077:
        raise ValueError('Credential input must be protected')
    global_input = json.loads(args.global_input.read_bytes())
    objects = resources(json.loads(args.credentials.read_bytes()), global_input, args.captcha == 'on')
    with open(args.output, 'x', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
        stream.write(json.dumps({'resources': objects}, indent=2) + '\n')
    print(json.dumps({'resources': len(objects), 'sha256': hashlib.sha256(args.output.read_bytes()).hexdigest(), 'runtime_accepted': False}))


if __name__ == '__main__':
    main()

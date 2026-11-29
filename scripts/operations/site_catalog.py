#!/usr/bin/env python3
"""The websites a deployment offers: who each is for, which account signs in, and where its generated password is kept. One list for the "Sites and sign-ins"
summary, credential publication and retrieval.

What is listed is what the Kit deploys and routes (the releases and hosts of the reference profile; for selection profiles only the Keycloak console and, with the
portals group, the two portal pages). Only the browser journey's own checks count as tested. Where the Kit does not create an account or no sign-in behaviour has been
established, the entry says so; nothing about MOSIP user provisioning is assumed.
"""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import chain_store_aws_cli

REFERENCE, SELECTION = 'rdi-reference', 'selection'
NOT_CREATED = 'A MOSIP user account with the right role. The Kit does not create one.'
UNKNOWN = 'Sign-in not established; the Kit generates no password for it.'


def _site(key, name, audience, account, profiles=(REFERENCE,), user=None, password=None, note='', host=True):
    return {'key': key, 'name': name, 'audience': audience, 'account': account, 'profiles': profiles, 'user': user, 'password': password, 'note': note, 'host': host}


# `user` is a literal name, or a path in the generated bundle when it starts with "@". `password` is a path in the generated bundle.
SITES = (
    _site('admin', 'MOSIP Admin portal', 'MOSIP administrators', NOT_CREATED, (REFERENCE, SELECTION)),
    _site('prereg', 'Pre-registration', 'Residents', 'Sign-in not tested.', (REFERENCE, SELECTION)),
    _site('pmp', 'Partner Management portal', 'Partners and partner administrators', NOT_CREATED),
    _site('resident', 'Resident portal', 'Residents', 'Sign-in not established.'),
    _site('regclient', 'Registration client download', 'Registration operators', 'Sign-in not established.'),
    _site('iam', 'Keycloak admin console', 'Operators', 'Generated user `admin`', (REFERENCE, SELECTION), user='admin',
          password='external_generated.keycloak_admin_password'),
    _site('iam-observ', 'Observation Keycloak', 'Operators', 'Generated user `admin`', user='admin', password='observation.keycloak_admin_password'),
    _site('rancher', 'Rancher', 'Operators', 'Generated user `admin`', user='admin', password='rancher_runtime.admin_password'),
    _site('minio', 'MinIO console', 'Operators', 'Generated user and password', user='@external_generated.bootstrap.minio_root_user',
          password='external_generated.bootstrap.minio_root_password'),
    _site('grafana', 'Grafana (inside Rancher monitoring, no address of its own)', 'Operators', 'Anonymous read-only view is on; generated `admin` password',
          user='admin', password='prerequisites.grafana_admin_password', note='How to reach it has not been established.', host=False),
    _site('kibana', 'Kibana (logs)', 'Operators', UNKNOWN),
    _site('kafka', 'Kafka UI', 'Operators', UNKNOWN),
    _site('activemq', 'ActiveMQ console', 'Operators', UNKNOWN),
    _site('smtp', 'Test mail inbox (mock mail server)', 'Operators and testers', UNKNOWN, note='Shows the messages the deployment sends, one-time codes included.'),
)


def for_profile(profile):
    wanted = REFERENCE if profile == REFERENCE else SELECTION
    return [site for site in SITES if wanted in site['profiles']]


def by_key(key):
    for site in SITES:
        if site['key'] == key:
            return site
    raise KeyError(key)


def address(site, domain):
    return 'https://%s.%s/' % (site['key'], domain) if site['host'] else None


def credential_object(environment, key):
    """The fixed place of a site's generated sign-in in the environment's protected store."""
    return 'environments/%s/credentials/%s.json' % (environment, key)


def _value(bundle, path):
    value = bundle
    for part in path.split('.'):
        value = value.get(part) if isinstance(value, dict) else None
    return value if isinstance(value, str) and value else None


def sign_in(site, bundle):
    """(username, password) from the generated bundle, or None when this deployment's bundle does not hold them."""
    if site['password'] is None:
        return None
    password = _value(bundle, site['password'])
    user = site['user']
    if user and user.startswith('@'):
        user = _value(bundle, user[1:])
    return (user, password) if user and password else None


def publish(environment, profile, domain, chain_id, generation, bundle, *, client, bucket, account, kms_key_arn, now):
    """Write each site's sign-in to its fixed place, replacing the previous deployment's under a conditional write. Returns the keys written; no value is returned."""
    written = []
    arguments = {'Bucket': bucket, 'ExpectedBucketOwner': account}
    for site in for_profile(profile):
        found = sign_in(site, bundle)
        if found is None:
            continue
        key = credential_object(environment, site['key'])
        body = json.dumps({'site': site['key'], 'url': address(site, domain), 'username': found[0], 'password': found[1], 'chain_id': chain_id,
                           'deployment_generation': generation, 'published_at': now.strftime('%Y-%m-%dT%H:%M:%SZ'),
                           'valid_for': 'only the deployment named here; check `status` before using it'}, sort_keys=True).encode() + b'\n'
        write = dict(arguments, Key=key, Body=body, ContentType='application/json', ServerSideEncryption='aws:kms', SSEKMSKeyId=kms_key_arn)
        # Existence is learned from the write, never from a read first: the environment role may not list objects here, so a missing one answers a read with 403.
        try:
            client.put_object(**write, IfNoneMatch='*')
        except Exception as error:
            if chain_store_aws_cli.error_code(error) not in ('PreconditionFailed', 'ConditionalRequestConflict', '412', '409'):
                raise
            client.put_object(**write, IfMatch=client.head_object(**arguments, Key=key)['ETag'])
        written.append(site['key'])
    return written

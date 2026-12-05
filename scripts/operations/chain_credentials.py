#!/usr/bin/env python3
"""Generate and retain the chain's generation-scoped credentials on a runner.

Requires the chain to exist (ownership and state written by chain_start) and this run to own it. Charts are read
from the verified artifact cache. Values go only to the encrypted generation store; nothing but a fixed token
and the stored object's version is printed.
"""
import argparse
import datetime as dt
import json
import os
import sys
import tempfile
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache
import chain_authorization_dispatch as dispatch
import chain_ownership
import chain_secret_store
import chain_state_store
import kit_environments as ke
import runner_credentials
import runner_saml
import site_catalog


def publish_sign_ins(environment, config, store, chain_id, generation, secrets):
    raw, _ = secrets.read('runner-inputs')
    env = ke.environment(environment, config)
    return site_catalog.publish(environment, env['profile'], env['domain'], chain_id, generation, json.loads(raw), client=store.client, bucket=store.bucket,
                                account=store.account_id, kms_key_arn=store.kms_key_arn, now=dt.datetime.now(dt.timezone.utc))


class CredentialFailure(Exception):
    """Carries only a fixed phase label."""


def run(environment, authorization_id, *, config=None, store=None, state_factory=None, ownership=None,
        secret_factory=None, lock_bytes=None, workdir=None, publisher=None):
    phase = 'configuration'
    try:
        print('Credential phase: configuration', flush=True)
        config = config or ke.load()
        store = store or dispatch.authorization_store(environment, config)
        record, _, _ = store.read(authorization_id)
        chain_id = record['id']
        phase = 'chain_state'
        print('Credential phase: chain_state', flush=True)
        common = (store.client, store.bucket, store.account_id, store.kms_key_arn, environment)
        verifier = {'storage_protection_verifier': store.storage_protection_verifier}
        state, _, _ = (state_factory or chain_state_store.ChainStateStore)(*common, chain_id, **verifier).read()
        phase = 'ownership'
        print('Credential phase: ownership', flush=True)
        (ownership or chain_ownership.ChainOwnership(*common, **verifier)).require_owner(
            chain_id=chain_id, deployment_generation=state['deployment_generation'],
            revision=state['revision'], authorization_id=authorization_id)
        phase = 'charts'
        print('Credential phase: charts', flush=True)
        lock_bytes = lock_bytes or (KIT / 'upstream-lock.json').read_bytes()
        lock = json.loads(lock_bytes)
        with tempfile.TemporaryDirectory(prefix='chain-credentials-', dir=workdir) as directory:
            os.chmod(directory, 0o700)
            artifact_cache.materialize_charts(store.client, store.bucket, store.account_id, environment, lock, directory,
                                              chart_names={'conf-secrets', 'keycloak-init'})
            phase = 'generate_and_retain'
            print('Credential phase: generate_and_retain', flush=True)
            secrets = (secret_factory or chain_secret_store.ChainSecretStore)(
                *common, state['deployment_generation'], **verifier)
            _, version = runner_credentials.generate_and_retain(secrets, lock, directory)
            phase = 'saml_signing'
            print('Credential phase: saml_signing', flush=True)
            _, saml_version = runner_saml.generate_and_retain(secrets)
        # A convenience copy of the website sign-ins at fixed places. The generated bundle above stays the source; a failure here is reported and stops nothing.
        print('Credential phase: publish_sign_ins', flush=True)
        try:
            published = (publisher or publish_sign_ins)(environment, config, store, chain_id, state['deployment_generation'], secrets)
        except Exception as error:
            published = 'not_published:%s' % type(error).__name__
        return {'chain_id': chain_id, 'deployment_generation': state['deployment_generation'],
                'object': 'runner-inputs', 'version': version, 'saml_signing_version': saml_version, 'site_sign_ins': published}
    except Exception:
        raise CredentialFailure(phase) from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--authorization-id', required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        result = run(args.environment, args.authorization_id)
    except CredentialFailure as failure:
        parser.error('Credential generation failed closed at ' + str(failure))
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Start a fresh chain: verify its authorization, take ownership and create durable state.

One repository has one deployment: before taking ownership, every OTHER registered environment is read with its own role and must hold nothing. The workflow runs
this step in one repository-wide concurrency group, so two simultaneous starts cannot both pass the check and then each take a different environment.

Order matters. Ownership is acquired once per empty environment (conditional write),
then the chain state is created with the deployment generation. A failure after the
ownership write leaves the guard held for reconciliation; it is never released here.
"""
import argparse
import datetime as dt
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_ownership
import chain_state_store
import kit_environments as ke


class StartFailure(Exception):
    """Carries only a fixed phase label, never a message."""


def _web_identity_token(env, opener=urllib.request.urlopen):
    """The job's GitHub OIDC token for AWS (the same identity the credentials action uses)."""
    request = urllib.request.Request(env['ACTIONS_ID_TOKEN_REQUEST_URL'] + '&audience=sts.amazonaws.com',
                                     headers={'Authorization': 'bearer ' + env['ACTIONS_ID_TOKEN_REQUEST_TOKEN']})
    with opener(request, timeout=60) as response:
        return json.load(response)['value']


def read_other_deployment(environment, config, *, env=None, run=subprocess.run, token=_web_identity_token):
    """'none', 'released' or 'held' for another registered environment, read under THAT environment's role in a separate process. Raises when it cannot be read."""
    env = dict(os.environ if env is None else env)
    with tempfile.TemporaryDirectory(prefix='sole-deployment-') as directory:
        path = Path(directory) / 'token'
        path.write_text(token(env))
        path.chmod(0o600)
        child = {name: value for name, value in env.items() if not name.startswith(('AWS_ACCESS_KEY', 'AWS_SECRET', 'AWS_SESSION', 'AWS_PROFILE', 'AWS_DEFAULT_PROFILE'))}
        child.update(AWS_ROLE_ARN=ke.identifiers(environment, config)['role_arn'], AWS_WEB_IDENTITY_TOKEN_FILE=str(path),
                     AWS_ROLE_SESSION_NAME='sole-deployment', AWS_REGION=config['aws']['region'], AWS_DEFAULT_REGION=config['aws']['region'])
        result = run([sys.executable, str(KIT / 'scripts/operations/deployment_lifecycle.py'), 'owner', '--environment', environment],
                     env=child, capture_output=True, text=True, timeout=300)
    if result.returncode:
        # The child's own last line is a fixed refusal code or an exception type; without it a first live failure could not be diagnosed.
        reason = (result.stderr or '').strip().splitlines()
        print('Reading environment %s failed (exit %s): %s' % (environment, result.returncode, reason[-1][:300] if reason else 'no message'), file=sys.stderr)
        raise ValueError('Another environment could not be read')
    answer = json.loads(result.stdout.strip().splitlines()[-1])
    if answer.get('environment') != environment or answer.get('deployment') not in ('none', 'released', 'held'):
        raise ValueError('Another environment gave no usable answer')
    return answer['deployment']


def require_sole_deployment(environment, config, read_other):
    """Refuse while any other registered environment is deployed, or cannot be shown not to be."""
    for other in sorted(config['environments']):
        if other == environment:
            continue
        try:
            found = read_other(other, config)
        except Exception:
            raise StartFailure('other_environment_unreadable:' + other) from None
        if found not in ('none', 'released'):
            raise StartFailure('other_environment_deployed:' + other)


def new_generation():
    return 'gen-' + secrets.token_hex(8)


def start(environment, authorization_id, *, lifecycle_scope, run_id, actions, config_path=None,
          store=None, ownership=None, state_factory=None, generation=None, now=None, read_other=read_other_deployment):
    """Return the chain identity after ownership and state exist."""
    phase = 'configuration'
    try:
        config_path = Path(config_path or KIT / 'sandbox-kit.config.json')
        config = ke.load(config_path)
        if ke.check(config, only_environment=environment) or environment not in config.get('environments', {}):
            raise ValueError('Invalid registered environment')
        revision = actions.get('sha')
        if not isinstance(revision, str) or not re.fullmatch(r'[0-9a-f]{40}', revision):
            raise ValueError('Invalid revision')
        phase = 'authorization_read'
        store = store or dispatch.authorization_store(environment, config)
        record, _, _ = store.read(authorization_id)
        dispatch.validate_current_scope(
            record, environment=environment, lifecycle_scope=lifecycle_scope, actions=actions,
            run_id=run_id, config=config, config_path=config_path, now=now)
        if record['commit'] != revision:
            raise ValueError('Revision differs from the authorization')
        chain_id = record['id']
        generation = generation or new_generation()
        phase = 'other_environments'
        require_sole_deployment(environment, config, read_other)
        phase = 'ownership_acquire'
        ownership = ownership or chain_ownership.ChainOwnership(
            store.client, store.bucket, store.account_id, store.kms_key_arn, environment,
            storage_protection_verifier=store.storage_protection_verifier)
        ownership.acquire(chain_id=chain_id, deployment_generation=generation,
                          revision=revision, authorization_id=authorization_id)
        phase = 'state_create'
        state = (state_factory or chain_state_store.ChainStateStore)(
            store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id,
            storage_protection_verifier=store.storage_protection_verifier)
        etag, version = state.create(chain_id, generation, revision)
        return {'chain_id': chain_id, 'deployment_generation': generation, 'revision': revision,
                'environment': environment, 'state_version': version}
    except StartFailure:
        raise
    except Exception:
        raise StartFailure(phase) from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--authorization-id', required=True)
    parser.add_argument('--lifecycle-scope', required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'),
               'sha': env.get('GITHUB_SHA'), 'actor': env.get('GITHUB_ACTOR'),
               'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR'),
               'event_name': env.get('GITHUB_EVENT_NAME'), 'actor_id': env.get('GITHUB_ACTOR_ID')}
    try:
        result = start(args.environment, args.authorization_id, lifecycle_scope=args.lifecycle_scope,
                       run_id=env.get('GITHUB_RUN_ID'), actions=actions)
    except StartFailure as failure:
        parser.error('Chain start failed closed at ' + str(failure))
    print(json.dumps(result, sort_keys=True))
    output = env.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('chain_id=' + result['chain_id'] + '\n')
            stream.write('deployment_generation=' + result['deployment_generation'] + '\n')


if __name__ == '__main__':
    main()

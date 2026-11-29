#!/usr/bin/env python3
"""Build and upload a chain's capacity stage review on a GitHub runner.

Everything comes from stores, never local files: the machine inputs are generated from the registered config, the
shared-base outputs and the generation's retained SSH key; the review is written to ephemeral storage and uploaded
to the environment's review location by digest. The chain gate validates this run first; it records nothing about
the attempt, which the plan job does. Only the review digest and its build time are printed.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_gate
import chain_ownership
import chain_secret_store
import chain_state_store
import kit_environments as ke


class ReviewFailure(Exception):
    """Carries only a fixed phase label."""


def upload(directory, bucket, environment, sha):
    destination = 's3://%s/environments/%s/reviews/stages/%s/' % (bucket, environment, sha)
    result = subprocess.run(['aws', 's3', 'cp', str(directory), destination, '--recursive', '--only-show-errors'],
                            capture_output=True, timeout=3600)
    if result.returncode:
        raise ValueError('Review upload failed')


def build(environment, chain_id, *, actions, now=None, config=None, store=None, state_factory=None, ownership=None,
          secret_factory=None, session=None, prepare=None, write=None, rebind=None, uploader=upload, workdir=None,
          subnet_key='0'):
    phase = 'gate'
    try:
        now = now or dt.datetime.now(dt.timezone.utc)
        config = config or ke.load()
        store = store or dispatch.authorization_store(environment, config)
        gate = chain_gate.authorize(environment, chain_id, 'capacity', 'plan', actions=actions, now=now, config=config,
                                    store=store, state_factory=state_factory, ownership=ownership)
        generation = gate['deployment_generation']
        phase = 'machine_inputs'
        verifier = {'storage_protection_verifier': store.storage_protection_verifier}
        secrets = (secret_factory or chain_secret_store.ChainSecretStore)(
            store.client, store.bucket, store.account_id, store.kms_key_arn, environment, generation, **verifier)
        if session is None:
            import boto3
            session = boto3.Session()
        if prepare is None:
            import runner_capacity_inputs
            prepare = runner_capacity_inputs.prepare
        with tempfile.TemporaryDirectory(prefix='capacity-review-', dir=workdir) as directory:
            os.chmod(directory, 0o700)
            tfvars = Path(directory) / 'machines.tfvars.json'
            prepare(environment, config, secrets, session, subnet_key, tfvars,
                    protected_bucket=store.bucket, deployment_generation=generation)
            phase = 'review'
            if write is None:
                import selection_template
                write = selection_template.write
            output = Path(directory) / 'review'
            write(environment, tfvars, output, actions['sha'], now)
            phase = 'rebind'
            if rebind is None:
                import review_preparation
                rebind = review_preparation.stage_rebind
            # Bind the current source files, as an apply requires; the template alone binds only the inputs.
            review = rebind(json.loads((output / 'stage.json').read_bytes()))
            raw = (json.dumps(review, indent=2) + '\n').encode()
            (output / 'stage.json').write_bytes(raw)
            sha = hashlib.sha256(raw).hexdigest()
            phase = 'upload'
            uploader(output, config['aws']['state_bucket'], environment, sha)
        return {'chain_id': chain_id, 'stage': 'capacity', 'attempt': gate['attempt'], 'review_sha256': sha,
                'review_issued_at': now.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
    except chain_gate.GateRefused:
        raise ReviewFailure('gate') from None
    except Exception as exc:
        # Demo infrastructure: show the exception type and a short message so a failure is diagnosable.
        failure = ReviewFailure(phase)
        failure.detail = type(exc).__name__ + ': ' + str(exc)[:200].replace(chr(10), ' ')
        raise failure from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'), 'sha': env.get('GITHUB_SHA'),
               'actor': env.get('GITHUB_ACTOR'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    try:
        result = build(args.environment, args.chain_id, actions=actions)
    except ReviewFailure as failure:
        parser.error('Capacity review failed closed at ' + str(failure) + ' (' + getattr(failure, 'detail', '') + ')')
    print(json.dumps(result, sort_keys=True))
    output = env.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('review_sha256=%s\nreview_issued_at=%s\nattempt=%d\n' % (
                result['review_sha256'], result['review_issued_at'], result['attempt']))


if __name__ == '__main__':
    main()

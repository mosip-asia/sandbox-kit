#!/usr/bin/env python3
"""Build a chain-bound pause or resume review from its retained capacity inventory."""
import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import capacity_review_runner
import chain_authorization_dispatch as dispatch
import chain_gate
import chain_stage_output
import chain_state_store
import kit_environments as ke


class LifecycleReviewFailure(Exception):
    """Carries only a bounded, non-secret phase label."""


def build(environment, chain_id, action, *, actions, now=None, config=None, store=None,
          state_factory=None, inventory_reader=None, describe=None, sources=None,
          uploader=capacity_review_runner.upload, workdir=None):
    phase = 'gate'
    try:
        if action not in ('pause', 'resume'):
            raise ValueError('Lifecycle review action must be pause or resume')
        now = now or dt.datetime.now(dt.timezone.utc)
        config = config or ke.load()
        store = store or dispatch.authorization_store(environment, config)
        gate = chain_gate.authorize(environment, chain_id, action, 'plan', actions=actions, now=now,
                                    config=config, store=store, state_factory=state_factory,
                                    continuation=chain_gate.continuation_from_environment(store, environment))

        phase = 'capacity_inventory'
        chain = (state_factory or chain_state_store.ChainStateStore)(
            store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id,
            storage_protection_verifier=store.storage_protection_verifier)
        state, _, _ = chain.read()
        capacity_attempts = state.get('stages', {}).get('capacity', [])
        if not capacity_attempts or capacity_attempts[-1][-1] not in ('applied', 'verified'):
            raise ValueError('The chain has no applied capacity inventory')
        capacity_attempt = len(capacity_attempts)
        if inventory_reader is None:
            inventory_reader = lambda: chain_stage_output.read(
                environment, chain_id, 'capacity', 'deploy', capacity_attempt,
                'foundation-inventory.json', store=store)
        inventory = inventory_reader()

        phase = 'review'
        import review_preparation
        import selection_template
        from reference_runtime import digest
        sources = sources if sources is not None else review_preparation.destroy_sources(KIT, environment)
        if describe is None:
            import boto3
            ec2 = boto3.Session().client('ec2', region_name=config['aws']['region'])
            describe = lambda ids: ec2.describe_instances(InstanceIds=ids)
        with tempfile.TemporaryDirectory(prefix='capacity-lifecycle-review-', dir=workdir) as directory:
            os.chmod(directory, 0o700)
            bundle = Path(directory) / 'bundle'
            bundle.mkdir(mode=0o700)
            template = (selection_template.reference_lifecycle_template
                        if ke.environment(environment, config)['profile'] == 'rdi-reference'
                        else selection_template.lifecycle_template)
            review, files = template(environment, action, sources, actions['sha'], now)
            for name, raw in files.items():
                target = bundle / name
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                target.write_bytes(raw)
                target.chmod(0o600)
            initial = (json.dumps(review, indent=2) + '\n').encode()
            (bundle / 'stage.json').write_bytes(initial)
            (bundle / 'stage.json').chmod(0o600)

            def fetch(name, target):
                if name != 'foundation-inventory.json':
                    raise ValueError('Unexpected lifecycle review input')
                Path(target).write_bytes(inventory)
                Path(target).chmod(0o600)

            review = review_preparation.lifecycle_review(
                review, KIT, bundle, actions['sha'], action, fetch=fetch, describe=describe)
            raw = (json.dumps(review, indent=2) + '\n').encode()
            (bundle / 'stage.json').write_bytes(raw)
            (bundle / 'stage.json').chmod(0o600)
            review_sha = hashlib.sha256(raw).hexdigest()
            phase = 'upload'
            uploader(bundle, config['aws']['state_bucket'], environment, review_sha)
        return {'chain_id': chain_id, 'stage': action, 'action': action,
                'attempt': gate['attempt'], 'review_sha256': review_sha,
                'review_issued_at': now.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
    except chain_gate.GateRefused:
        raise LifecycleReviewFailure('gate') from None
    except Exception as exc:
        failure = LifecycleReviewFailure(phase)
        failure.detail = type(exc).__name__ + ': ' + str(exc)[:200].replace(chr(10), ' ')
        raise failure from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--action', choices=('pause', 'resume'), required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'),
               'sha': env.get('GITHUB_SHA'), 'actor': env.get('GITHUB_ACTOR'),
               'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    try:
        result = build(args.environment, args.chain_id, args.action, actions=actions)
    except LifecycleReviewFailure as failure:
        parser.error('Capacity lifecycle review failed closed at ' + str(failure) +
                     ' (' + getattr(failure, 'detail', '') + ')')
    print(json.dumps(result, sort_keys=True))
    output = env.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('review_sha256=%s\nattempt=%d\nreview_issued_at=%s\n' % (
                result['review_sha256'], result['attempt'], result['review_issued_at']))


if __name__ == '__main__':
    main()

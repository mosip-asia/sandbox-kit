#!/usr/bin/env python3
"""Build and upload the machines-layer disposal review for a chain that deployed only capacity.

The chain gate validates a teardown `plan` first. The disposal review is derived from the chain's own capacity
review bundle, never from local files: same inputs, current sources bound, `disposal` and `capacity_only` set, and
nothing approved. It authorizes nothing: planning and applying are separate gated steps, and the disposal itself
refuses unless the cluster layers hold no managed resource. Only the review digest and build time are printed.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import capacity_review_runner
import chain_authorization_dispatch as dispatch
import chain_gate
import kit_environments as ke

VALIDITY = dt.timedelta(hours=48)


class TeardownReviewFailure(Exception):
    """Carries only a fixed phase label."""


def fetch(bucket, environment, sha, directory):
    source = 's3://%s/environments/%s/reviews/stages/%s/' % (bucket, environment, sha)
    result = subprocess.run(['aws', 's3', 'sync', source, str(directory), '--only-show-errors'],
                            capture_output=True, timeout=3600)
    if result.returncode:
        raise ValueError('Capacity bundle download failed')


def disposal_review(capacity_review, environment, revision, now, sources, disposal_stage):
    """The unapproved machines disposal review derived from a capacity review."""
    if tuple(capacity_review.get('stages', {})) != ('capacity',) or capacity_review.get('environment') != environment:
        raise ValueError('A single capacity review for this environment is required')
    stage = disposal_stage(capacity_review['stages']['capacity'], None, [], sources)
    stage['capacity_only'] = True
    result = {k: v for k, v in capacity_review.items() if k != 'stages'}
    result.update(kit_revision=revision, expires_at=(now + VALIDITY).isoformat(), stages={'capacity': stage})
    return result


def build(environment, chain_id, bundle_sha256, *, actions, now=None, config=None, store=None, state_factory=None,
          ownership=None, fetcher=fetch, uploader=capacity_review_runner.upload, workdir=None, sources=None,
          disposal_stage=None, continuation=None):
    phase = 'gate'
    try:
        now = now or dt.datetime.now(dt.timezone.utc)
        config = config or ke.load()
        store = store or dispatch.authorization_store(environment, config)
        # `continuation` is None for the finish and every normal run (nothing changes). The DEV cleanup workflow, which runs after the setup authorization
        # expired, sets KIT_CONTINUATION_AUTHORIZATION_ID, and the gate then judges this plan under its fresh cleanup binding instead of the expired record.
        chain_gate.authorize(environment, chain_id, 'teardown', 'plan', actions=actions, now=now, config=config,
                             store=store, state_factory=state_factory, ownership=ownership,
                             continuation=continuation or chain_gate.continuation_from_environment(store, environment))
        phase = 'restore'
        with tempfile.TemporaryDirectory(prefix='teardown-review-', dir=workdir) as directory:
            os.chmod(directory, 0o700)
            source = Path(directory) / 'capacity'
            output = Path(directory) / 'disposal'
            source.mkdir(mode=0o700)
            fetcher(config['aws']['state_bucket'], environment, bundle_sha256, source)
            raw = (source / 'stage.json').read_bytes()
            if hashlib.sha256(raw).hexdigest() != bundle_sha256:
                raise ValueError('The capacity bundle differs from its digest')
            phase = 'review'
            if sources is None or disposal_stage is None:
                import review_preparation
                sources = review_preparation.destroy_sources(KIT, environment)
                disposal_stage = review_preparation.disposal_stage
            review = disposal_review(json.loads(raw), environment, actions['sha'], now, sources, disposal_stage)
            shutil.copytree(source, output)
            body = (json.dumps(review, indent=2) + '\n').encode()
            (output / 'stage.json').write_bytes(body)
            sha = hashlib.sha256(body).hexdigest()
            phase = 'upload'
            uploader(output, config['aws']['state_bucket'], environment, sha)
        return {'chain_id': chain_id, 'stage': 'teardown', 'review_sha256': sha,
                'review_issued_at': now.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
    except chain_gate.GateRefused:
        raise TeardownReviewFailure('gate') from None
    except Exception as exc:
        # Demo infrastructure: show the exception type and a short message so a failure is diagnosable.
        failure = TeardownReviewFailure(phase)
        failure.detail = type(exc).__name__ + ': ' + str(exc)[:200].replace(chr(10), ' ')
        raise failure from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--bundle-sha256', required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'), 'sha': env.get('GITHUB_SHA'),
               'actor': env.get('GITHUB_ACTOR'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    try:
        result = build(args.environment, args.chain_id, args.bundle_sha256, actions=actions)
    except TeardownReviewFailure as failure:
        parser.error('Teardown review failed closed at ' + str(failure) + ' (' + getattr(failure, 'detail', '') + ')')
    print(json.dumps(result, sort_keys=True))
    output = env.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('review_sha256=%s\nreview_issued_at=%s\n' % (result['review_sha256'], result['review_issued_at']))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Prepare the hosts bootstrap: pass the gate, restore the sealed review and cached artifacts, approve once.

The gate claims the single-use execution record for exactly this attempt and moves it `planned` to `authorized`.
Only after that claim does this module restore the retained bundle (a tar of the review, which holds private keys)
and every locked artifact from the artifact cache, verifying each digest, and write the approved host review.
That approval carries the chain id as its authorization and exists nowhere else. The attempt then moves to
`applying`. Nothing is bootstrapped here.
"""
import argparse
import datetime as dt
import hashlib
import io
import json
import os
import sys
import tarfile
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache
import chain_authorization_dispatch as dispatch
import chain_gate
import chain_stage_output
import chain_state_store
import kit_environments as ke
import public_facts

MAX_ARCHIVE_FILES = 4096


class HostsApplyRefused(Exception):
    """Carries only a fixed phase label."""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(archive_bytes, directory):
    """Unpack the sealed bundle, refusing anything but plain files at safe relative paths."""
    root = Path(directory).resolve()
    count = 0
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode='r') as tar:
        for member in tar.getmembers():
            name = Path(member.name)
            if (not member.isfile() or name.is_absolute() or '..' in name.parts or not member.name or
                    count >= MAX_ARCHIVE_FILES):
                raise ValueError('Unsafe archive member')
            target = (root / name).resolve()
            if root not in target.parents:
                raise ValueError('Archive member escapes the bundle')
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            target.write_bytes(tar.extractfile(member).read())
            target.chmod(0o600)
            count += 1


def restore_artifacts(review, store, environment, bundle_root, bundle_prefix):
    """Place every artifact the review binds from the cache, verifying each locked digest as it is consumed."""
    args = {'Bucket': store.bucket, 'ExpectedBucketOwner': store.account_id}
    placed = 0
    rows = review['stages']['hosts']['bound_files']
    # Every artifact the review binds must be bound where the restore places it: a row under any other path would be skipped silently.
    bound = [row for row in rows if '/artifacts/' in row['path']]
    if any(not row['path'].startswith(bundle_prefix + 'artifacts/') for row in bound):
        raise ValueError('An artifact is bound under an unexpected path')
    for row in rows:
        if not row['path'].startswith(bundle_prefix + 'artifacts/'):
            continue
        # A missing, unreadable or short object raises here and a changed one fails the digest check: nothing is placed unverified.
        data = artifact_cache._read(store.client, args, artifact_cache.object_key(environment, row['sha256']))
        if _sha(data) != row['sha256']:
            raise ValueError('A cached artifact differs from its locked digest')
        target = Path(bundle_root) / row['path'][len(bundle_prefix):]
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target.write_bytes(data)
        target.chmod(0o644)
        placed += 1
    if placed != len(bound):
        raise ValueError('Not every bound artifact was restored from the cache')
    return placed


def approved_review(review, chain_id, revision, now, bundle):
    """The approved form of a prepared, unapproved hosts review, as the approval path produces it."""
    import review_preparation
    stage = review['stages']['hosts']
    if (tuple(review['stages']) != ('hosts',) or review.get('kit_revision') != revision or stage.get('approved') is not False or
            now >= dt.datetime.fromisoformat(review['expires_at'])):
        raise ValueError('Only an unexpired, unapproved hosts review at this commit can be approved')
    stage.update(approved=True, authorization_id=chain_id)
    review_preparation.approve_host_review(stage, chain_id, bundle)
    return review


def prepare(environment, chain_id, attempt_plan, review_sha256, bundle_sha256, review_issued_at, bundle_root, work, *,
            actions, now=None, config=None, store=None, state_factory=None, ownership=None, claims=None,
            bundle_prefix=None, approve=approved_review, action='deploy'):
    phase = 'gate'
    try:
        import review_preparation
        bundle_prefix = bundle_prefix or review_preparation.BUNDLE
        now = now or dt.datetime.now(dt.timezone.utc)
        config = config or ke.load()
        store = store or dispatch.authorization_store(environment, config)
        if action == 'inspect':
            # Read-only inspection of an already bootstrapped hosts stage: validated as a verify/inspect, which
            # claims nothing and moves no attempt. The sealed review of the planned attempt is reused.
            chain_gate.authorize(environment, chain_id, 'verify', 'inspect', actions=actions, now=now, config=config,
                                 store=store, state_factory=state_factory, ownership=ownership)
            attempt = attempt_plan
        else:
            claim = chain_gate.authorize(environment, chain_id, 'hosts', 'deploy', actions=actions, now=now,
                                         review_sha256=review_sha256, plan_sha256=bundle_sha256,
                                         review_issued_at=review_issued_at, config=config, store=store,
                                         state_factory=state_factory, ownership=ownership, claims=claims)
            if claim.get('claimed') is not True or claim['attempt'] != attempt_plan:
                raise ValueError('No execution claim for the planned attempt')
            attempt = claim['attempt']
        phase = 'evidence'
        sealed = chain_stage_output.read(environment, chain_id, 'hosts', 'plan', attempt, 'bundle.tar', store=store)
        stage_json = chain_stage_output.read(environment, chain_id, 'hosts', 'plan', attempt, 'stage.json', store=store)
        if _sha(sealed) != bundle_sha256 or _sha(stage_json) != review_sha256:
            raise ValueError('The retained bundle is not the reviewed one')
        phase = 'restore'
        bundle_root = Path(bundle_root)
        bundle_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        extract(sealed, bundle_root)
        review = json.loads(stage_json)
        restore_artifacts(review, store, environment, bundle_root, bundle_prefix)
        phase = 'approval'
        approved = approve(review, chain_id, actions['sha'], now, bundle_root)
        body = (json.dumps(approved, indent=2) + '\n').encode()
        work = Path(work)
        work.mkdir(parents=True, exist_ok=True, mode=0o700)
        (work / 'approved-stage.json').write_bytes(body)
        (work / 'approved-stage.json').chmod(0o600)
        if action == 'deploy':
            phase = 'state_transition'
            chain = (state_factory or chain_state_store.ChainStateStore)(
                store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id,
                storage_protection_verifier=store.storage_protection_verifier)
            state, etag, _ = chain.read()
            chain.transition(etag, chain_id=chain_id, deployment_generation=state['deployment_generation'],
                             revision=state['revision'], stage='hosts', attempt=attempt, status='applying')
        return {'chain_id': chain_id, 'stage': 'hosts', 'attempt': attempt, 'approved_review_sha256': _sha(body)}
    except chain_gate.GateRefused:
        raise HostsApplyRefused('gate') from None
    except Exception as exc:
        # Demo infrastructure: show the exception type and a short message so a failure is diagnosable.
        failure = HostsApplyRefused(phase)
        failure.detail = type(exc).__name__ + ': ' + str(exc)[:200].replace(chr(10), ' ')
        raise failure from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--action', choices=('deploy', 'inspect'), default='deploy')
    parser.add_argument('--attempt', type=int, required=True)
    parser.add_argument('--review-sha256', required=True)
    parser.add_argument('--bundle-sha256', required=True)
    parser.add_argument('--review-issued-at', required=True)
    parser.add_argument('--bundle-root', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'), 'sha': env.get('GITHUB_SHA'),
               'actor': env.get('GITHUB_ACTOR'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    issued = dt.datetime.fromisoformat(args.review_issued_at[:-1] + '+00:00')
    try:
        result = prepare(args.environment, args.chain_id, args.attempt, args.review_sha256, args.bundle_sha256, issued,
                         args.bundle_root, args.work, actions=actions, action=args.action)
    except HostsApplyRefused as refusal:
        parser.error('Hosts apply preparation refused at ' + str(refusal) + ' (' + public_facts.text(getattr(refusal, 'detail', '')) + ')')
    print(json.dumps(result, sort_keys=True))
    output = env.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('attempt=%d\napproved_review_sha256=%s\n' % (result['attempt'], result['approved_review_sha256']))


if __name__ == '__main__':
    main()

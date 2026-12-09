#!/usr/bin/env python3
"""Retain a one-use eSignet journey intent and mark its chain attempt planned."""
import argparse
import datetime as dt
import hashlib
import json
import os
import sys

KIT = __import__('pathlib').Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_stage_interface
import chain_state_store
import kit_environments as ke


def retain(environment, chain_id, review_sha256, stage, attempt, *, store, state_factory=None, now=None):
    # The browser journey is no longer run by any workflow; these readers stay for old records and for the credential reader. `attempt=None` takes the next one. The eSignet journey is done once.
    if (stage not in ('esignet-journey', 'vpn-journey') or
            (attempt != 1 if stage == 'esignet-journey' else attempt is not None and (type(attempt) is not int or attempt < 1))):
        raise ValueError('Invalid journey execution coordinates')
    if len(review_sha256) != 64 or any(c not in '0123456789abcdef' for c in review_sha256):
        raise ValueError('Invalid journey review digest')
    now = now or dt.datetime.now(dt.timezone.utc)
    chain = (state_factory or chain_state_store.ChainStateStore)(
        store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id,
        storage_protection_verifier=store.storage_protection_verifier)
    state, etag, _ = chain.read()
    if state['environment'] != environment or state['chain_id'] != chain_id:
        raise ValueError('Journey chain identity differs from protected state')
    if attempt is None:
        attempt = len(state['stages'].get(stage, [])) + 1
    manifest = {'schema': 1, 'environment': environment, 'chain_id': chain_id, 'stage': stage,
                'action': 'journey', 'attempt': attempt, 'revision': state['revision'],
                'review_sha256': review_sha256,
                'issued_at': now.astimezone(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')}
    raw = (json.dumps(manifest, sort_keys=True, separators=(',', ':'))+'\n').encode()
    plan_sha256 = hashlib.sha256(raw).hexdigest()
    prefix = chain_stage_interface.evidence_prefix(environment, chain_id, stage, 'journey', attempt)
    store.client.put_object(Bucket=store.bucket, ExpectedBucketOwner=store.account_id,
                            Key=prefix+'journey-intent.json', Body=raw, ContentType='application/json',
                            IfNoneMatch='*', ServerSideEncryption='aws:kms', SSEKMSKeyId=store.kms_key_arn)
    chain.transition(etag, chain_id=chain_id, deployment_generation=state['deployment_generation'],
                     revision=state['revision'], stage=stage, attempt=attempt, status='planned')
    return {'chain_id': chain_id, 'stage': stage, 'action': 'journey', 'attempt': attempt,
            'review_sha256': review_sha256, 'plan_sha256': plan_sha256, 'review_issued_at': manifest['issued_at'],
            'evidence_prefix': prefix}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--review-sha256', required=True)
    parser.add_argument('--stage', required=True)
    parser.add_argument('--attempt', required=True, help='a number, or `next` for the following browser journey')
    args = parser.parse_args(argv)
    os.umask(0o077)
    result = retain(args.environment, args.chain_id, args.review_sha256, args.stage, None if args.attempt == 'next' else int(args.attempt),
                    store=dispatch.authorization_store(args.environment, ke.load()))
    print(json.dumps(result, sort_keys=True))
    output = os.environ.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('plan_sha256='+result['plan_sha256']+'\n')
            stream.write('review_issued_at='+result['review_issued_at']+'\n')
            stream.write('attempt=%d\n' % result['attempt'])


if __name__ == '__main__':
    raise SystemExit(main())

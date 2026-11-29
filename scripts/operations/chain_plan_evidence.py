#!/usr/bin/env python3
"""Retain a stage plan's evidence in the encrypted store and record the attempt as planned.

The saved binary plan, its JSON and the proposed review are uploaded under the chain's own evidence key with SSE-KMS,
each written once. Their digests are checked against the digests the planning run recorded inside the review, so
the apply job can restore them and trust nothing else. Only digests, counts and resource addresses are printed;
the binary plan can hold secrets and is never printed or uploaded as a GitHub artifact.
"""
import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_stage_interface
import chain_state_store
import kit_environments as ke
import mosip_recovery

FILES = ('prepared.tfplan', 'prepared-plan.json', 'proposed-stage.json')


class EvidenceFailure(Exception):
    """Carries only a fixed phase label."""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def retain(environment, chain_id, stage, attempt, work, *, store, state_factory=None, review_stage=None):
    review_stage = review_stage or stage
    phase = 'inputs'
    try:
        work = Path(work)
        raw = {name: (work / name).read_bytes() for name in FILES}
        proposed = json.loads(raw['proposed-stage.json'])
        try:
            candidate = proposed['stages'][review_stage]
        except (KeyError, TypeError):
            phase = 'binding_review_stage'
            raise ValueError('The plan review stage is missing') from None
        phase = 'binding_plan_sha256'
        if candidate.get('plan_sha256') != _sha(raw['prepared.tfplan']):
            raise ValueError('The retained binary plan digest differs from the review')
        phase = 'binding_plan_json_sha256'
        if candidate.get('plan_json_sha256') != _sha(raw['prepared-plan.json']):
            raise ValueError('The retained plan JSON digest differs from the review')
        phase = 'binding_approval'
        if candidate.get('approved') is not False:
            raise ValueError('The plan review is not marked unapproved')
        phase = 'binding'
        plan = json.loads(raw['prepared-plan.json'])
        changes = [r for r in plan.get('resource_changes') or [] if r.get('mode') == 'managed']
        counts = {'create': 0, 'update': 0, 'delete': 0, 'no-op': 0}
        for row in changes:
            for action in row['change']['actions']:
                if action in counts:
                    counts[action] += 1
        if stage == 'mosip' and attempt > 1:
            phase = 'recovery_plan_gate'  # a recovery pass may only create what is missing
            mosip_recovery.assert_recovery_counts(plan)
        prefix = chain_stage_interface.evidence_prefix(environment, chain_id, stage, 'plan', attempt)
        phase = 'upload'
        args = {'Bucket': store.bucket, 'ExpectedBucketOwner': store.account_id}
        # `counts` and `recovery_plan_gate` are additive evidence (action counts only, no plan content); consumers read only `files`.
        manifest = {'schema': 1, 'chain_id': chain_id, 'stage': stage, 'attempt': attempt,
                    'counts': counts, 'recovery_plan_gate': 'passed' if stage == 'mosip' and attempt > 1 else 'not_applicable',
                    'files': {name: {'sha256': _sha(data), 'bytes': len(data)} for name, data in sorted(raw.items())}}
        for name, data in list(raw.items()) + [('plan-evidence.json', (json.dumps(manifest, sort_keys=True) + '\n').encode())]:
            store.client.put_object(**args, Key=prefix + name, Body=data, ContentType='application/octet-stream',
                                    IfNoneMatch='*', ServerSideEncryption='aws:kms', SSEKMSKeyId=store.kms_key_arn)
        phase = 'state_transition'
        chain = (state_factory or chain_state_store.ChainStateStore)(
            store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id,
            storage_protection_verifier=store.storage_protection_verifier)
        state, etag, _ = chain.read()
        if attempt != len(state['stages'].get(stage, [])) + 1:
            raise ValueError('The attempt does not follow the recorded history')
        chain.transition(etag, chain_id=chain_id, deployment_generation=state['deployment_generation'],
                         revision=state['revision'], stage=stage, attempt=attempt, status='planned')
        return {'chain_id': chain_id, 'stage': stage, 'attempt': attempt, 'evidence_prefix': prefix,
                'plan_sha256': candidate['plan_sha256'], 'plan_json_sha256': candidate['plan_json_sha256'],
                'review_sha256': _sha(raw['proposed-stage.json']), 'counts': counts,
                'addresses': sorted(candidate.get('allowed_addresses') or [])}
    except Exception:
        raise EvidenceFailure(phase) from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--stage', required=True)
    parser.add_argument('--review-stage', help='stage name inside the review when it differs from the chain stage')
    parser.add_argument('--attempt', type=int, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        store = dispatch.authorization_store(args.environment, ke.load())
        result = retain(args.environment, args.chain_id, args.stage, args.attempt, args.work, store=store,
                          review_stage=args.review_stage)
    except EvidenceFailure as failure:
        parser.error('Plan evidence failed closed at ' + str(failure))
    print(json.dumps(result, sort_keys=True))
    output = os.environ.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('plan_sha256=%s\nreview_sha256=%s\n' % (result['plan_sha256'], result['review_sha256']))
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as stream:
            stream.write('## Saved plan\n\nCreate %(create)d, update %(update)d, delete %(delete)d, unchanged %(no-op)d.\n\n' % result['counts']
                         + '\n'.join('- `%s`' % a for a in result['addresses']) + '\n')


if __name__ == '__main__':
    main()

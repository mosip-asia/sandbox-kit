#!/usr/bin/env python3
"""Prepare a stage apply: pass the gate, restore the retained plan, and write the approved review.

The gate claims the single-use execution record for this exact attempt and moves it `planned` to `authorized`.
Only after that claim does this module restore the plan evidence from the encrypted store, verify every digest
against the manifest and the saved review, and write the approved review that `reference_stages.py deploy`
accepts. The approval has no other source: it carries the chain id as its authorization and exists only here.
The attempt is then moved to `applying`. Nothing is applied here.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_gate
import chain_stage_interface
import chain_state_store
import kit_environments as ke
import public_facts

FILES = ('prepared.tfplan', 'prepared-plan.json', 'proposed-stage.json')


class ApplyRefused(Exception):
    """Carries only a fixed phase label."""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _read(client, args, key):
    stream = client.get_object(**args, Key=key)['Body']
    try:
        return stream.read(1024 * 1024 * 1024)
    finally:
        if hasattr(stream, 'close'):
            stream.close()


def approved_review(proposed, stage, chain_id, revision, now, capacity=None, action=None):
    """The approved form of a planned, unapproved plain stage, exactly as the approval path produces it."""
    candidate = proposed['stages'][stage]
    if (len(proposed['stages']) != 1 or proposed.get('kit_revision') != revision or candidate.get('approved') is not False or
            not candidate.get('plan_path') or now >= dt.datetime.fromisoformat(proposed['expires_at'])):
        raise ValueError('Only an unexpired, unapproved, planned stage at this commit can be approved')
    approved = json.loads(json.dumps(proposed))
    target = approved['stages'][stage]
    target.update(approved=True, authorization_id=chain_id)
    lifecycle_action = target.get('action') if target.get('action') in ('pause', 'resume') else None
    lifecycle = lifecycle_action is not None
    if lifecycle and (stage != 'capacity' or action != lifecycle_action):
        raise ValueError('Lifecycle authorization must match the capacity action and chain gate')
    target['capacity_lifecycle_authorized'] = lifecycle_action
    capacity_allowed = (stage == 'capacity' and not lifecycle) if capacity is None else capacity
    if lifecycle and capacity_allowed:
        raise ValueError('Lifecycle authorization cannot grant capacity apply permission')
    target['capacity_apply_allowed'] = bool(capacity_allowed)
    return approved


def with_apply_budget(approved, stage):
    """The normal chain's cluster-apply job is the only job sized for the long MOSIP apply budget; other stages keep the reviewed one."""
    if stage == 'mosip':
        from reference_runtime import chain_apply_timeout_seconds
        target = approved['stages'][stage]
        target['apply_timeout_seconds'] = max(target.get('apply_timeout_seconds', 0), chain_apply_timeout_seconds(stage))
    return approved


def prepare(environment, chain_id, stage, review_sha256, plan_sha256, review_issued_at, work, *, actions, now=None,
            config=None, store=None, state_factory=None, ownership=None, claims=None, action='deploy',
            review_stage=None, bundle_sha256=None, bundle_root=None, continuation=None):
    review_stage = review_stage or stage
    phase = 'gate'
    try:
        now = now or dt.datetime.now(dt.timezone.utc)
        config = config or ke.load()
        store = store or dispatch.authorization_store(environment, config)
        claim = chain_gate.authorize(environment, chain_id, stage, action, actions=actions, now=now,
                                     review_sha256=review_sha256, plan_sha256=plan_sha256,
                                     review_issued_at=review_issued_at, config=config, store=store,
                                     state_factory=state_factory, ownership=ownership, claims=claims,
                                     continuation=continuation or chain_gate.continuation_from_environment(store, environment))
        if claim.get('claimed') is not True:
            raise ValueError('No execution claim')
        attempt = claim['attempt']
        phase = 'evidence'
        prefix = chain_stage_interface.evidence_prefix(environment, chain_id, stage, 'plan', attempt)
        args = {'Bucket': store.bucket, 'ExpectedBucketOwner': store.account_id}
        manifest = json.loads(_read(store.client, args, prefix + 'plan-evidence.json'))
        work = Path(work)
        work.mkdir(parents=True, exist_ok=True, mode=0o700)
        raw = {}
        for name in FILES:
            data = _read(store.client, args, prefix + name)
            if _sha(data) != manifest['files'][name]['sha256']:
                raise ValueError('Retained evidence differs from its manifest')
            raw[name] = data
        proposed = json.loads(raw['proposed-stage.json'])
        if (_sha(raw['proposed-stage.json']) != review_sha256 or _sha(raw['prepared.tfplan']) != plan_sha256 or
                proposed['stages'][review_stage].get('plan_sha256') != plan_sha256):
            raise ValueError('Retained evidence is not the reviewed plan')
        if bundle_sha256 is not None:
            # A stage whose review carries files (tfvars, kubeconfig, charts, tools) restores its sealed bundle from the
            # same retained evidence, digest-checked, before anything is approved.
            phase = 'bundle'
            import chain_stage_output
            import hosts_apply
            sealed = chain_stage_output.read(environment, chain_id, stage, 'plan', attempt, 'bundle.tar', store=store)
            if _sha(sealed) != bundle_sha256:
                raise ValueError('The retained bundle is not the reviewed one')
            hosts_apply.extract(sealed, bundle_root)
        phase = 'approval'
        lifecycle = action in ('pause', 'resume')
        approved = approved_review(proposed, review_stage, chain_id, actions['sha'], now,
                                   capacity=(review_stage == 'capacity' and not lifecycle)
                                   if bundle_sha256 is not None else not lifecycle,
                                   action=action)
        with_apply_budget(approved, review_stage)
        for name in ('prepared.tfplan', 'prepared-plan.json'):
            target = work / name
            target.write_bytes(raw[name])
            target.chmod(0o600)
        body = (json.dumps(approved, indent=2) + '\n').encode()
        (work / 'approved-stage.json').write_bytes(body)
        (work / 'approved-stage.json').chmod(0o600)
        phase = 'state_transition'
        chain = (state_factory or chain_state_store.ChainStateStore)(
            store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id,
            storage_protection_verifier=store.storage_protection_verifier)
        state, etag, _ = chain.read()
        chain.transition(etag, chain_id=chain_id, deployment_generation=state['deployment_generation'],
                         revision=state['revision'], stage=stage, attempt=attempt, status='applying')
        return {'chain_id': chain_id, 'stage': stage, 'attempt': attempt, 'approved_review_sha256': _sha(body),
                'plan_sha256': plan_sha256}
    except chain_gate.GateRefused:
        raise ApplyRefused('gate') from None
    except Exception as exc:
        # Demo infrastructure: show the exception type and a short message so a failure is diagnosable.
        failure = ApplyRefused(phase)
        failure.detail = type(exc).__name__ + ': ' + str(exc)[:200].replace(chr(10), ' ')
        raise failure from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--stage', required=True)
    parser.add_argument('--action', choices=('deploy', 'teardown', 'pause', 'resume'), default='deploy')
    parser.add_argument('--review-stage', help='stage name inside the review when it differs from the chain stage')
    parser.add_argument('--bundle-sha256', help='restore the sealed review bundle (stages whose review carries files)')
    parser.add_argument('--bundle-root', type=Path)
    parser.add_argument('--review-sha256', required=True)
    parser.add_argument('--plan-sha256', required=True)
    parser.add_argument('--review-issued-at', required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'), 'sha': env.get('GITHUB_SHA'),
               'actor': env.get('GITHUB_ACTOR'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    issued = dt.datetime.fromisoformat(args.review_issued_at[:-1] + '+00:00')
    try:
        result = prepare(args.environment, args.chain_id, args.stage, args.review_sha256, args.plan_sha256, issued,
                         args.work, actions=actions, action=args.action, review_stage=args.review_stage,
                         bundle_sha256=args.bundle_sha256, bundle_root=args.bundle_root)
    except ApplyRefused as refusal:
        parser.error('Apply preparation refused at ' + str(refusal) + ' (' + public_facts.text(getattr(refusal, 'detail', '')) + ')')
    print(json.dumps(result, sort_keys=True))
    output = env.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('attempt=%d\napproved_review_sha256=%s\n' % (result['attempt'], result['approved_review_sha256']))


if __name__ == '__main__':
    main()

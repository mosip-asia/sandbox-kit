#!/usr/bin/env python3
"""Admit only an interrupted chain to the orchestrator's teardown path, and recover its exact public digest handoffs from the original run.

The operation that calls this TEARS THE CHAIN DOWN. It is refused unless the chain's own run is one that tears down by itself (a rehearsal `start`, or a
Selection-profile hold that ended without recording its hold), that run has ended, and no hold was ever recorded for the chain. A held environment ends only
through the finish (or, after its authorization expired, the cleanup) workflow. Anything that cannot be read refuses.
"""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import kit_environments as ke

SHA = re.compile(r'^[0-9a-f]{64}$')
# The only runs whose chain is meant to end torn down: workflow file -> the exact run title for one environment. Any other workflow or operation is refused,
# so a later operation that leaves an environment running is refused without having to be listed here.
SELF_ENDING_RUNS = {'.github/workflows/sandbox-kit-orchestrator.yml': 'Orchestrator | start | %s',
                    '.github/workflows/sandbox-kit-orchestrator-hackathon-hold.yml': 'Selection-profile hold | %s'}


class RecoveryRefused(ValueError):
    """Carries only a fixed message."""


def hold_recorded(environment, chain_id, store):
    """Whether a hold was ever recorded for the chain: its key in the version listing (a delete marker counts). The chain-store role may list versions but
    answers a missing key with AccessDenied, so a read cannot tell absence; any listing that fails or is incomplete raises."""
    key = 'environments/%s/dev-path/holds/%s.json' % (environment, chain_id)
    marker = {}
    for _ in range(5):
        page = store.client.list_object_versions(Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Prefix=key, **marker)
        if any(row.get('Key') == key for kind in ('Versions', 'DeleteMarkers') for row in page.get(kind, [])):
            return True
        if page.get('IsTruncated') is False:
            return False
        key_marker, version_marker = page.get('NextKeyMarker'), page.get('NextVersionIdMarker')
        if page.get('IsTruncated') is not True or not key_marker or not version_marker:
            break
        marker = {'KeyMarker': key_marker, 'VersionIdMarker': version_marker}
    raise RecoveryRefused('Refused: whether this chain is a held environment could not be established')


def require_interrupted(environment, chain_id, *, original_run, held):
    """Refuse unless this chain is an interrupted one that was meant to be torn down."""
    if held is not False:
        raise RecoveryRefused('Refused: this chain is a held environment. Nothing was changed. To end it deliberately, dispatch the DEV finish workflow '
                              '(or the DEV cleanup workflow after its authorization expired) with the same chain ID.')
    title = SELF_ENDING_RUNS.get(original_run.get('path'))
    title_matches = title is not None and original_run.get('display_title') == title % environment
    if not title_matches and original_run.get('path') == '.github/workflows/sandbox-kit-orchestrator.yml':
        # New dispatches display the public profile; older runs displayed the deployment ID.
        try:
            import profile_selector
            config = ke.load()
            for choice in profile_selector.CHOICES:
                try:
                    selected = profile_selector.resolve(choice, config)
                except ValueError:
                    continue
                if selected == environment and original_run.get('display_title') == title % choice:
                    title_matches = True
                    break
        except Exception:
            title_matches = False
    if (not title_matches or original_run.get('status') != 'completed' or
            str(original_run.get('id')) != chain_id.removeprefix('chain-')):
        raise RecoveryRefused('Refused: this chain is not an interrupted rehearsal (its own run must be a completed `start` or Selection-profile hold '
                              'run of this environment). Nothing was changed.')


def read_run(run_id):
    repository = os.environ['GITHUB_REPOSITORY']
    proc = subprocess.run(['gh', 'api', 'repos/%s/actions/runs/%s' % (repository, run_id)], check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, timeout=60)
    return json.loads(proc.stdout)


def _result_objects(log, chain_id):
    found = {}
    for line in log.splitlines():
        start = line.find('{')
        if start < 0:
            continue
        try:
            value = json.loads(line[start:])
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(value, dict) and value.get('chain_id') == chain_id:
            stage = value.get('stage')
            if stage in ('capacity', 'platform', 'mosip'):
                found[stage] = value
    return found


def recover(chain_id, *, run_logs):
    if not isinstance(chain_id, str) or not re.fullmatch(r'chain-[0-9]{6,20}', chain_id):
        raise ValueError('Invalid chain identifier')
    records = _result_objects(run_logs, chain_id)
    capacity, mosip = records.get('capacity'), records.get('mosip')
    if not capacity or not mosip:
        raise ValueError('Frozen orchestrator run does not contain capacity and MOSIP review records')
    bundle = capacity.get('review_sha256')
    review = mosip.get('review_sha256')
    mosip_bundle = mosip.get('bundle_sha256')
    attempt = mosip.get('attempt')
    if (not all(isinstance(x, str) and SHA.fullmatch(x) for x in (bundle, review, mosip_bundle)) or
            not isinstance(attempt, int) or not 1 <= attempt <= 100):
        raise ValueError('Frozen orchestrator run has incomplete MOSIP handoff values')
    return {'chain_id': chain_id, 'capacity_bundle_sha256': bundle,
            'mosip_attempt': attempt, 'mosip_review_sha256': review,
            'mosip_bundle_sha256': mosip_bundle}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'chain-[0-9]{6,20}', args.chain_id):
        parser.error('Invalid chain identifier')
    run_id = args.chain_id.removeprefix('chain-')
    try:
        config = ke.load()
        if args.environment not in config.get('environments', {}):
            raise RecoveryRefused('Refused: unregistered environment')
        store = dispatch.authorization_store(args.environment, config)
        require_interrupted(args.environment, args.chain_id, original_run=read_run(run_id),
                            held=hold_recorded(args.environment, args.chain_id, store))
    except RecoveryRefused as refusal:
        parser.error(str(refusal))
    except Exception as exc:
        parser.error('Refused: the chain could not be checked (' + type(exc).__name__ + '). Nothing was changed.')
    proc = subprocess.run(['gh', 'run', 'view', run_id, '--log'], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          env=os.environ.copy(), timeout=180)
    result = recover(args.chain_id, run_logs=proc.stdout)
    args.output.write_text(json.dumps(result, sort_keys=True) + '\n', encoding='utf-8')
    args.output.chmod(0o600)
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
        for key, value in result.items():
            output.write(key + '=' + str(value) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()

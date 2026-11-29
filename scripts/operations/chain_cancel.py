#!/usr/bin/env python3
"""Cancel only the matching in-progress unattended-chain Actions run."""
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
import chain_ownership
import chain_state_store
import kit_environments as ke
import orchestrator_actor


# A browser-started chain is the orchestrator run itself (chain-<run id>), which calls the unattended chain as a reusable
# workflow, so the Actions API reports the orchestrator as the run's workflow. Run 44712484874 is the evidence.
CHAIN_RUN_PATHS = frozenset({'.github/workflows/sandbox-kit-orchestrator.yml',
                             '.github/workflows/sandbox-kit-unattended-chain.yml'})


class CancelFailure(RuntimeError):
    """A safe, fixed cancel failure."""
    def __init__(self, phase):
        self.phase = phase
        super().__init__(phase)


def validate_run(chain_id, environment, ownership, state, authorization, run):
    """Bind the target Actions run to the current owner, state and original author."""
    run_id = validate_scope(chain_id, environment, ownership, state, authorization)
    if (run.get('id') != int(run_id) or run.get('event') != 'workflow_dispatch' or
            run.get('path') not in CHAIN_RUN_PATHS or
            run.get('head_sha') != state.get('revision') or
            run.get('actor', {}).get('login') != authorization.get('actor') or
            run.get('status') not in ('queued', 'in_progress')):
        raise CancelFailure('run')
    return run_id


def validate_scope(chain_id, environment, ownership, state, authorization):
    """Refuse released or mismatched chains before querying the Actions API."""
    match = re.fullmatch(r'chain-([0-9]{6,20})', chain_id or '')
    if not match:
        raise CancelFailure('identity')
    run_id = match.group(1)
    if (ownership.get('status') == 'released' or ownership.get('chain_id') != chain_id or
            ownership.get('authorization_id') != chain_id or
            ownership.get('deployment_generation') != state.get('deployment_generation') or
            ownership.get('revision') != state.get('revision') or
            state.get('chain_id') != chain_id or authorization.get('id') != chain_id or
            authorization.get('commit') != state.get('revision') or
            authorization.get('environments', {}).get(environment, {}).get('profile') is None):
        raise CancelFailure('scope')
    return run_id


def cancel(environment, chain_id, *, actions, event, config=None, store=None,
           run_reader=None, run_canceller=None):
    """Authenticate the browser dispatch and cancel only its matching live run."""
    phase = 'configuration'
    try:
        config = config or ke.load()
        if ke.check(config, only_environment=environment) or environment not in config.get('environments', {}):
            raise CancelFailure('configuration')
        if actions.get('repository') != config['github']['repository'] or actions.get('ref') != 'refs/heads/' + config['github']['branch']:
            raise CancelFailure('configuration')
        phase = 'actor'
        orchestrator_actor.verify_actor(config, actions, event)
        phase = 'protected-store'
        store = store or dispatch.authorization_store(environment, config)
        verifier = {'storage_protection_verifier': store.storage_protection_verifier}
        common = (store.client, store.bucket, store.account_id, store.kms_key_arn, environment)
        phase = 'ownership'
        ownership, _ = chain_ownership.ChainOwnership(*common, **verifier).read()
        chain_id = chain_id.strip() if isinstance(chain_id, str) else chain_id
        match = re.fullmatch(r'chain-[0-9]{6,20}', chain_id or '')
        if not match:
            raise CancelFailure('identity')
        phase = 'state'
        state, _, _ = chain_state_store.ChainStateStore(*common, chain_id, **verifier).read()
        phase = 'authorization'
        authorization, _, _ = store.read(chain_id)
        # Any authorized operator may cancel, whoever started the run; `validate_run` still binds the target run to its own author.
        repository = config['github']['repository']
        phase = 'scope'
        run_id = validate_scope(chain_id, environment, ownership, state, authorization)
        run_reader = run_reader or (lambda run_id: _github_run(repository, run_id))
        run_canceller = run_canceller or (lambda run_id: _github_cancel(repository, run_id))
        phase = 'run-lookup'
        validate_run(chain_id, environment, ownership, state, authorization, run_reader(run_id))
        phase = 'run-cancel'
        run_canceller(run_id)
        return {'environment': environment, 'chain_id': chain_id, 'run_id': run_id, 'status': 'cancel_requested'}
    except CancelFailure:
        raise
    except Exception:
        raise CancelFailure(phase) from None


def _github_run(repository, run_id):
    result = subprocess.run(['gh', 'api', 'repos/' + repository + '/actions/runs/' + run_id],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=900)
    if result.returncode:
        detail = result.stderr.decode('utf-8', 'replace') if isinstance(result.stderr, bytes) else str(result.stderr)
        match = re.search(r'HTTP [^ ]+ ([0-9]{3})', detail)
        raise CancelFailure('run-lookup-http-' + (match.group(1) if match else 'unknown'))
    try:
        value = json.loads(result.stdout)
    except (TypeError, ValueError, UnicodeDecodeError):
        raise CancelFailure('run-lookup-response') from None
    if not isinstance(value, dict):
        raise CancelFailure('run-lookup-response')
    return value


def _github_cancel(repository, run_id):
    result = subprocess.run(['gh', 'api', '--method', 'POST', 'repos/' + repository +
                             '/actions/runs/' + run_id + '/cancel'], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, check=False, timeout=900)
    if result.returncode:
        raise ValueError('Run cancel failed')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    args = parser.parse_args(argv)
    env = os.environ
    try:
        actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'),
                   'event_name': env.get('GITHUB_EVENT_NAME'), 'actor': env.get('GITHUB_ACTOR'),
                   'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR'), 'actor_id': env.get('GITHUB_ACTOR_ID')}
        event = json.loads(Path(env['GITHUB_EVENT_PATH']).read_text())
        result = cancel(args.environment, args.chain_id, actions=actions, event=event)
    except Exception as exc:
        parser.error('Chain cancel failed closed (' + (exc.phase if isinstance(exc, CancelFailure) else type(exc).__name__) + ')')
    output = '## Chain cancellation requested\n\nEnvironment: %s\n\nChain: %s\n\nActions run: %s\n' % (
        result['environment'], result['chain_id'], result['run_id'])
    print(json.dumps(result, sort_keys=True))
    summary = env.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as stream:
            stream.write(output)
    return 0


if __name__ == '__main__':
    sys.exit(main())

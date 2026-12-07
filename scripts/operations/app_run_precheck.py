#!/usr/bin/env python3
"""Refuse an app update while a deployment or another app update is running."""
import argparse
import os
import re
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(KIT / 'scripts/implementation'), str(KIT / 'scripts/operations')]

import deployment_lifecycle
import deployment_store
import kit_environments as ke


class Refused(ValueError):
    """A fixed message safe to show in a public run."""


def check(runs, current_run):
    for run in runs:
        if str(run.get('id')) == str(current_run):
            continue
        path = str(run.get('path', '')).split('@', 1)[0]
        name = path.rsplit('/', 1)[-1]
        if (name.startswith('sandbox-kit-orchestrator') or name.startswith('sandbox-kit-chain-') or
                name in ('sandbox-kit-unattended-chain.yml', 'sandbox-kit-app-update.yml', 'diagnostic_dev-app.yml',
                         'sandbox-kit-foundation.yml', 'sandbox-kit-shared-base.yml')):
            raise Refused('A deployment or app update is running or waiting. Wait for it to finish, then retry.')


def check_power(states):
    power = deployment_lifecycle.power(states)
    if power == 'stopped':
        raise Refused('The environment is paused. Resume it before updating the app.')
    if power != 'running':
        raise Refused('The environment hosts are not all running. Resume or deploy the environment before updating the app.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment')
    parser.add_argument('--require-running', action='store_true')
    args = parser.parse_args(argv)
    stage = 'loading the configuration'
    try:
        config = ke.load()
        if not os.environ.get('GITHUB_RUN_ID') or os.environ.get('GITHUB_REPOSITORY') != config['github']['repository']:
            raise Refused('Unable to verify the current repository and run.')
        stage = 'listing the workflow runs'
        runs = deployment_store._Collectors(None, None, config).list_runs()
        check(runs, os.environ['GITHUB_RUN_ID'])
        if args.require_running:
            stage = 'reading the host power state'
            if not args.environment or args.environment not in config.get('environments', {}):
                raise Refused('The environment is not registered.')
            check_power(deployment_lifecycle.instance_reader(args.environment, config)())
    except Exception as error:
        if isinstance(error, Refused):
            print(str(error), file=sys.stderr)
        else:
            # Name the stage and the error type so a failure can be told apart; the text is cut short and secrets are masked by the runner.
            # Account ids, ARNs and bucket names can appear in cloud errors, and this log is public in a public repository: mask them.
            detail = re.sub(r'\b\d{10,}\b', '***', re.sub(r'arn:[^\s,;)\'"]+', 'arn:***', ' '.join(str(error).split())))[:300]
            print(f'Could not check running workflows while {stage} ({type(error).__name__}: {detail}); retry.', file=sys.stderr)
        return 1
    print('No deployment or app update is running or waiting.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

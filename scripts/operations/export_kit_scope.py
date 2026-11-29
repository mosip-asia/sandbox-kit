#!/usr/bin/env python3
"""Export one registered environment's non-secret scope into a GitHub Actions job environment.

Workflows call this once after checkout instead of reading repository variables, so the account,
region, state bucket, OIDC role and private probe address come only from the reviewed
sandbox-kit.config.json. It never reads a secret and never calls AWS or GitHub.

In Actions it also refuses to continue unless the running repository and ref are the registered
repository and trusted branch. Every exported value is checked against a conservative character set,
so nothing can inject extra lines into the job environment file.
"""
import argparse
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
import kit_environments as ke

SAFE = re.compile(r'[A-Za-z0-9_./:@-]+')


def scope_variables(environment, prefix='KIT_', config=None, require_probe=False, reference_only=False, actions=None):
    """The variables to export for `environment`, or ValueError. `actions` is {'repository', 'ref'} when running in Actions."""
    config = config or ke.load()
    scope = ke.operation_scope(environment, config)  # raises unless the environment is declared and the config valid
    if reference_only and scope['profile'] != 'rdi-reference':
        raise ValueError('This workflow serves the reference environment only')
    if actions is not None:
        github = config['github']
        if actions.get('repository') != github['repository']:
            raise ValueError('This repository is not the registered repository')
        if actions.get('ref') != 'refs/heads/' + github['branch']:
            raise ValueError('Only the registered trusted branch may use this scope')
    probe = config.get('access', {}).get('private_probe_ip')
    if require_probe and not probe:
        raise ValueError('Set access.private_probe_ip in sandbox-kit.config.json for the private access check')
    values = {prefix + 'ACCOUNT': scope['account'], prefix + 'REGION': scope['region'], prefix + 'BUCKET': scope['bucket'],
              prefix + 'ROLE': scope['role_arn'], 'KIT_ENVIRONMENT': environment, 'KIT_PROFILE': ke.aws_profile(config),
              'KIT_STATE_PREFIX': ke.identifiers(environment, config)['state_prefix']}
    if probe:
        values['KIT_PRIVATE_PROBE_IP'] = probe
    for name, value in values.items():
        if not isinstance(value, str) or not SAFE.fullmatch(value):
            raise ValueError('Refusing to export an unsafe value for ' + name)
    return values


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--environment', required=True, help='registered environment id from sandbox-kit.config.json')
    parser.add_argument('--prefix', default='KIT_', help='prefix of the ACCOUNT, REGION, BUCKET and ROLE variables (default KIT_)')
    parser.add_argument('--env-file', type=Path, default=os.environ.get('GITHUB_ENV') and Path(os.environ['GITHUB_ENV']))
    parser.add_argument('--require-probe', action='store_true', help='fail unless access.private_probe_ip is configured')
    parser.add_argument('--reference', action='store_true', help='fail unless the environment is the rdi-reference environment')
    args = parser.parse_args(argv)
    actions = None
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        actions = {'repository': os.environ.get('GITHUB_REPOSITORY'), 'ref': os.environ.get('GITHUB_REF')}
    try:
        values = scope_variables(args.environment, args.prefix, require_probe=args.require_probe,
                                 reference_only=args.reference, actions=actions)
    except ValueError as error:
        parser.error(str(error))
    lines = ''.join('%s=%s\n' % item for item in values.items())
    if args.env_file:
        with args.env_file.open('a') as stream:
            stream.write(lines)
    print('Registered scope for %s: account %s, region %s, bucket %s, role %s' % (
        args.environment, values[args.prefix + 'ACCOUNT'], values[args.prefix + 'REGION'],
        values[args.prefix + 'BUCKET'], values[args.prefix + 'ROLE']))
    if not args.env_file:
        print(lines, end='')


if __name__ == '__main__':
    main()

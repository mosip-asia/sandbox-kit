#!/usr/bin/env python3
"""Resolve a public profile choice to exactly one configured deployment ID."""
import argparse
from pathlib import Path
import sys

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import kit_environments as ke

CHOICES = {'rdi-reference': ('rdi-reference', 'full'), 'hackathon-small': ('hackathon', 'small')}


def resolve(choice, config):
    if choice not in CHOICES:
        raise ValueError('Unknown profile selection.')
    environments = config.get('environments')
    if not isinstance(environments, dict):
        raise ValueError('The configured deployments are unavailable.')
    profile, size = CHOICES[choice]
    matches = [name for name, row in environments.items() if isinstance(name, str) and isinstance(row, dict)
               and row.get('profile') == profile and row.get('size') == size]
    if len(matches) != 1 or not ke.ENV_ID.fullmatch(matches[0]):
        raise ValueError('The selected profile must match exactly one valid configured deployment.')
    return matches[0]


def resolve_request(choice, config, operation, confirmation):
    if operation == 'destroy' and confirmation != choice:
        raise ValueError('To destroy, confirm the selected profile.')
    return resolve(choice, config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', required=True, choices=sorted(CHOICES))
    parser.add_argument('--operation', required=True)
    parser.add_argument('--confirm', default='')
    args = parser.parse_args()
    try:
        config = ke.load()
    except Exception:
        parser.exit(2, 'Profile selection failed: the configuration could not be read.\n')
    try:
        print(resolve_request(args.profile, config, args.operation, args.confirm))
    except ValueError as failure:
        parser.exit(2, str(failure) + '\n')


if __name__ == '__main__':
    main()

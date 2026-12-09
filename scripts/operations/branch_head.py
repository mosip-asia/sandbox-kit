#!/usr/bin/env python3
"""Refuse unless this workflow run's commit is the current head of the configured branch, then optionally run a command.

A run works on the commit it was dispatched at. A re-run of an old run, or a run that waited while the branch moved on, still holds the old commit, and anything that changes
shared infrastructure from that commit would put old content back (the gateway document is the example: an old commit's program would replace the current one). So a run that
may change something checks this first, and again immediately before the change, under the shared guard:

    branch_head.py                        only check
    branch_head.py -- COMMAND [ARGS...]   check, then replace this process with the command (no shell)

It fails closed: an unreadable answer from GitHub, a missing token or a different commit all refuse, with a fixed reason and nothing else printed.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
SHA = re.compile(r'[0-9a-f]{40}')
REASONS = {
    'not_branch_head': 'This run is not at the current head of the branch, so it will not change shared infrastructure. Dispatch the workflow again.',
    'head_unreadable': 'The current head of the branch could not be read, so nothing was changed.',
    'scope': 'The repository or branch differs from the registered configuration.',
}


class Refused(ValueError):
    def __init__(self, code):
        super().__init__(REASONS[code])
        self.code = code


def head_of(repository, branch, run=subprocess.run):
    try:
        done = run(['gh', 'api', 'repos/%s/git/ref/heads/%s' % (repository, branch), '--jq', '.object.sha'], capture_output=True, text=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        raise Refused('head_unreadable') from None
    sha = (done.stdout or '').strip()
    if done.returncode or not SHA.fullmatch(sha):
        raise Refused('head_unreadable')
    return sha


def check(environ=None, config=None, run=subprocess.run):
    environ = os.environ if environ is None else environ
    if config is None:
        import kit_environments as ke
        config = ke.load()
    repository, branch, commit = config['github']['repository'], config['github']['branch'], environ.get('GITHUB_SHA', '')
    if environ.get('GITHUB_REPOSITORY') != repository or environ.get('GITHUB_REF') != 'refs/heads/' + branch or not SHA.fullmatch(commit):
        raise Refused('scope')
    if head_of(repository, branch, run) != commit:
        raise Refused('not_branch_head')


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    command = []
    if '--' in argv:
        index = argv.index('--')
        argv, command = argv[:index], argv[index + 1:]
    if argv:
        print('usage: branch_head.py [-- COMMAND ...]', file=sys.stderr)
        return 2
    try:
        check()
    except Refused as refused:
        print('::error title=%s::%s' % (refused.code, refused))
        return 1
    if command:
        os.execvp(command[0], command)
    print('This run is at the current head of the branch.')
    return 0


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
"""Record reviewed public dispatch inputs and elapsed durations, without cloud calls."""
import argparse
from datetime import datetime, timezone
import html
import json
import os
import re
from pathlib import Path
import subprocess
import time

PUBLIC_INPUTS = {
    'environment': r'[a-z][a-z0-9-]{0,38}[a-z0-9]',
    'profile': r'hackathon|rdi-reference', 'size': r'nano|small|full',
    'action': r'plan|deploy|reapply|verify|pause|resume|destroy',
    'phase': r'plan|plan-reapply|deploy|reapply|recover|cleanup',
    'review_bundle_sha256': r'[0-9a-f]{64}', 'instance_id': r'i-[0-9a-f]{17}',
}


def now():
    return datetime.now(timezone.utc).isoformat()


def public_inputs(raw):
    values = json.loads(raw or '{}')
    if not isinstance(values, dict):
        raise ValueError('Dispatch inputs must be an object')
    return {key: value if key in PUBLIC_INPUTS and isinstance(value, str) and re.fullmatch(PUBLIC_INPUTS[key], value) else '[redacted: input not reviewed or outside public format]'
            for key, value in values.items()}


def summary(text):
    target = os.environ.get('GITHUB_STEP_SUMMARY')
    if target:
        with Path(target).open('a') as stream:
            stream.write(text + '\n')


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['start', 'finish', 'measure'])
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--state', type=Path)
    parser.add_argument('--label', default='operation')
    args, command = parser.parse_known_args()
    if args.mode != 'measure' and command:
        parser.error('Unexpected arguments')
    os.umask(0o077)
    if args.mode == 'measure':
        command = command[1:] if command[:1] == ['--'] else command
        if not command:
            parser.error('measure requires a command after --')
        started, clock, code = now(), time.monotonic_ns(), None
        try:
            code = subprocess.call(command)
            return code
        finally:
            result = {'label': args.label, 'started_at_utc': started, 'completed_at_utc': now(),
                      'duration_seconds': round((time.monotonic_ns() - clock) / 1e9, 3),
                      'exit_code': code, 'scope': 'command wall time; excludes queue and runner setup'}
            save(args.output, result)
            summary('### ' + html.escape(args.label) + ' duration\n\n' + str(result['duration_seconds']) + ' seconds; exit code ' + str(code) + '.')
    elif args.mode == 'start':
        values = public_inputs(os.environ.get('KIT_RUN_INPUTS', '{}'))
        record = {'workflow': os.environ.get('GITHUB_WORKFLOW'), 'run_id': os.environ.get('GITHUB_RUN_ID'),
                  'attempt': os.environ.get('GITHUB_RUN_ATTEMPT'), 'ref': os.environ.get('GITHUB_REF'),
                  'source_commit': os.environ.get('GITHUB_SHA'), 'inputs': values, 'started_at_utc': now()}
        save(args.output, record)
        if args.state:
            save(args.state, {'monotonic_ns': time.monotonic_ns()})
        print('Selected run parameters: ' + json.dumps(values, sort_keys=True))
        rows = ''.join('<tr><td>' + html.escape(str(key)) + '</td><td><code>' + html.escape(json.dumps(value)) + '</code></td></tr>' for key, value in values.items())
        summary('## Selected run parameters\n\n<table>' + (rows or '<tr><td>No dispatch inputs</td></tr>') + '</table>\n\nSource: <code>' + html.escape(record['source_commit'] or '') + '</code>')
    else:
        if not args.output.exists() or not args.state or not args.state.exists():
            summary('Timing omitted: run metadata initialization did not finish.')
            return 0
        record = json.loads(args.output.read_text())
        clock = json.loads(args.state.read_text())['monotonic_ns']
        record.update(completed_at_utc=now(), duration_seconds=round((time.monotonic_ns() - clock) / 1e9, 3),
                      status=os.environ.get('KIT_JOB_STATUS', 'unknown'), scope='job after checkout; excludes queue and checkout; Actions API job timing is authoritative')
        save(args.output, record)
        summary('### Run duration\n\n' + str(record['duration_seconds']) + ' seconds; status ' + html.escape(record['status']) + '.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

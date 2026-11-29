#!/usr/bin/env python3
"""Controlled drill of the retained-lock reconciliation, run inside one orchestrator run (operation `lock-drill`).

A normal chain that tears down cleanly never leaves a Terraform lock behind, so it proves nothing about reconciliation.
This drill leaves one on purpose, on the real guard key and one real state-lock key of the environment, and checks what
`guard_reconcile.py --same-run` does with it. It runs only when the environment is idle, creates only exact objects it
names itself (conditional creates, conditional deletes), and touches no AWS resource and no Terraform state.

  hold --kind foreign   take the environment guard, plant a lock whose `Who` is another machine, leave a process behind so
                        the guard is retained, and exit
  hold --kind own       the same, but the lock's `Who` is this runner's own Terraform identity
  check --expect refused   reconcile must refuse; both objects must still exist; the drill then removes its own planted
                        objects with conditional deletes so the second case starts clean
  check --expect released  reconcile must release the lock and the guard; both objects must be gone
  cleanup               always runs last: removes, by exact version, only what this run's drill left: a lock whose ID is one the
                        drill planted (each hold phase reports the ID it planted) and the guard that names this run, so a failed
                        drill cannot leave the environment blocked and can never remove somebody else's lock
  precheck              refuse unless the guard and the lock are absent and no other run of this repository is queued, waiting,
                        pending or in progress (every status, every page; an incomplete listing refuses)

Each hold and each check runs as its own job, so the holder is a completed, hosted job when the closing check runs.

Recovering the planted lock's ID. A hold phase reports the ID of the lock it planted as a job output, and the checks and the
cleanup use it. Because a job output can be lost (the job is cancelled or fails after the lock is planted, or the output
never reaches the next job), each hold also writes a marker object BEFORE it plants the lock:
`environments/<env>/drill/<run id>/<foreign|own>.json` holds the run, the repository, the kind and the lock ID it is about to
plant. If the output is missing, the checks and the cleanup read the marker for this run and kind. If an output and a marker
both exist they must agree, or nothing is done. A lock whose ID neither an output nor a marker names is ambiguous: it is
never deleted, the guard is kept, and the cleanup fails loudly. By hand: read the lock (its `ID`, `Who`, `Created`) and the
guard (its `run_id`), confirm that no run of the repository is active, and delete each by exact version.

Markers are retained on purpose. The environment role's scoped-state policy (checked in, and read from the deployed roles) lets
it Get and Put anything under `environments/<env>/` but Delete only `*.tflock` objects and the guard, so it can write and read
a marker and cannot delete one. Widening the role just to tidy a 200-byte object was not worth a permission change; each
marker is named by run id, written once (`If-None-Match`), and stays as evidence of what the drill planted. A reviewed bootstrap
change could grant Delete on `environments/<env>/drill/*` later if that is wanted.
"""
import argparse
import datetime
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from kit_environments import identifiers
import with_guard

FOREIGN_WHO = 'drill-intruder@another-machine'
LAYER = 'mosip'


def keys(environment):
    names = identifiers(environment)
    return names['guard_key'], names['state_prefix'] + '/' + LAYER + '/terraform.tfstate.tflock', names['state_prefix'] + '/' + LAYER + '/terraform.tfstate'


def marker_key(environment, run_id, kind):
    return 'environments/%s/drill/%s/%s.json' % (environment, run_id, kind)


def lock_body(who, bucket, state_key, now):
    """The JSON Terraform's S3 backend writes for a lock: ID, Operation, Info, Who, Version, Created, Path."""
    return {'ID': str(uuid.uuid4()), 'Operation': 'OperationTypeApply', 'Info': '', 'Who': who, 'Version': '1.16.0',
            'Created': now.strftime('%Y-%m-%dT%H:%M:%S.%f') + '000Z', 'Path': bucket + '/' + state_key}


def aws(*parts, check=True):
    result = subprocess.run(['aws'] + list(parts), capture_output=True, text=True)
    if check and result.returncode:
        raise RuntimeError(' '.join(parts[:2]) + ' failed: ' + result.stderr.strip())
    return result


def head(bucket, account, key):
    result = aws('s3api', 'head-object', '--bucket', bucket, '--key', key, '--expected-bucket-owner', account, '--output', 'json', check=False)
    if result.returncode:
        if 'Not Found' in result.stderr or '404' in result.stderr:
            return None
        raise RuntimeError('head-object failed: ' + result.stderr.strip())
    return json.loads(result.stdout)


ACTIVE_STATUSES = ('queued', 'in_progress', 'waiting', 'requested', 'pending')


def active_other_runs(repository, current, call=None, per_page=100, max_pages=20):
    """Every run of the repository, other than this one, that could still take the environment guard. Each non-terminal
    status is listed on its own, page by page, until the pages add up to the API's total; anything malformed, changing or
    incomplete raises, so an unclear picture refuses the drill instead of passing it."""
    def default(argv):
        result = subprocess.run(argv, capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError('The run listing could not be read')
        return result.stdout
    call = call or default
    found = set()
    for status in ACTIVE_STATUSES:
        rows, total = [], None
        for page in range(1, max_pages + 1):
            data = json.loads(call(['gh', 'api', 'repos/%s/actions/runs?status=%s&per_page=%d&page=%d' % (repository, status, per_page, page)]))
            listed = data.get('workflow_runs')
            if not isinstance(listed, list) or not isinstance(data.get('total_count'), int):
                raise RuntimeError('The run listing is malformed')
            if total is not None and data['total_count'] != total:
                raise RuntimeError('The run listing changed while it was read')
            total = data['total_count']
            rows.extend(listed)
            if len(rows) >= total or not listed:
                break
        if len(rows) != total:
            raise RuntimeError('The run listing is incomplete (%s: %d of %d)' % (status, len(rows), total))
        found.update(r['id'] for r in rows if r['id'] != int(current))
    return sorted(found)


def precheck(args):
    guard, lock, _ = keys(args.environment)
    try:
        others = active_other_runs(args.repository, int(args.current_run))
    except (RuntimeError, ValueError, KeyError) as error:
        raise SystemExit('Refused: the active runs could not be established completely (%s)' % error)
    if others:
        raise SystemExit('Refused: another run is in progress (%s)' % others)
    for key in (guard, lock):
        if head(args.bucket, args.account, key) is not None:
            raise SystemExit('Refused: %s already exists; the environment is not idle' % key)
    print('Drill preconditions hold: no other run, no guard, no lock')


def plant_and_stay(args):
    """The guarded command: plant the lock, then leave a process in the command's process group so the guard is retained."""
    _, lock_key, state_key = keys(args.environment)
    who = FOREIGN_WHO if args.kind == 'foreign' else with_guard.terraform_who()
    body = lock_body(who, args.bucket, state_key, datetime.datetime.now(datetime.timezone.utc))
    # The marker comes first: if the lock is planted and this job's output is then lost, the ID can still be recovered.
    marker = Path(os.environ['RUNNER_TEMP']) / 'drill-marker.json'
    marker.write_text(json.dumps({'run_id': str(args.current_run), 'repository': args.repository, 'kind': args.kind, 'lock_id': body['ID']}))
    aws('s3api', 'put-object', '--bucket', args.bucket, '--key', marker_key(args.environment, args.current_run, args.kind), '--body', str(marker),
        '--if-none-match', '*', '--expected-bucket-owner', args.account, '--server-side-encryption', 'AES256')
    path = Path(os.environ['RUNNER_TEMP']) / 'drill-lock.json'
    path.write_text(json.dumps(body))
    aws('s3api', 'put-object', '--bucket', args.bucket, '--key', lock_key, '--body', str(path), '--if-none-match', '*',
        '--expected-bucket-owner', args.account, '--server-side-encryption', 'AES256')
    # The exact lock the drill planted: later phases and the cleanup act only on this ID.
    output = os.environ.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('lock_id=%s\n' % body['ID'])
    # Not detached into its own session: it must stay in this command's process group so with_guard sees a descendant.
    subprocess.Popen(['sleep', '900'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print('Planted a %s lock %s and left a process behind' % (args.kind, body['ID']))


def run_reconcile(args, output):
    return subprocess.run([sys.executable, str(Path(__file__).resolve().parent / 'guard_reconcile.py'), '--environment', args.environment,
                           '--bucket', args.bucket, '--account', args.account, '--repository', args.repository,
                           '--current-run', str(args.current_run), '--same-run', '--own-job-prefix', args.own_job_prefix,
                           '--output', output], capture_output=True, text=True)


def read_lock(args, lock):
    return json.loads(aws('s3', 'cp', 's3://%s/%s' % (args.bucket, lock), '-').stdout)


def read_marker(args, kind):
    """The marker for this run and kind, or None; refuses a marker that does not name this run, repository and kind."""
    key = marker_key(args.environment, args.current_run, kind)
    if head(args.bucket, args.account, key) is None:
        return None
    marker = json.loads(aws('s3', 'cp', 's3://%s/%s' % (args.bucket, key), '-').stdout)
    if (str(marker.get('run_id')) != str(args.current_run) or marker.get('repository') != args.repository or marker.get('kind') != kind
            or not isinstance(marker.get('lock_id'), str) or not marker['lock_id']):
        raise SystemExit('Drill failed: the marker for %s is not this run\'s; nothing was touched' % kind)
    return marker['lock_id']


def resolve_lock_id(args, kind):
    """The lock ID a check may act on: the job output, the marker, or both when they agree. Neither, or a conflict, refuses."""
    reported, marked = (getattr(args, 'expected_lock_id', None) or None), read_marker(args, kind)
    if reported and marked and reported != marked:
        raise SystemExit('Drill failed: the reported lock ID and the marker disagree; nothing was touched')
    resolved = reported or marked
    if not resolved:
        raise SystemExit('Drill failed: neither a job output nor a marker names the planted lock, so it is ambiguous and nothing was touched')
    return resolved


def check(args):
    guard, lock, _ = keys(args.environment)
    expected = resolve_lock_id(args, 'foreign' if args.expect == 'refused' else 'own')
    guard_head, lock_head = head(args.bucket, args.account, guard), head(args.bucket, args.account, lock)
    if guard_head is None or lock_head is None:
        raise SystemExit('Drill failed: the hold job did not leave both the guard and the lock')
    if read_lock(args, lock).get('ID') != expected:
        raise SystemExit('Drill failed: the lock present is not the one the hold job planted; nothing was touched')
    output = os.path.join(os.environ['RUNNER_TEMP'], 'drill-reconcile.json')
    result = run_reconcile(args, output)
    after_guard, after_lock = head(args.bucket, args.account, guard), head(args.bucket, args.account, lock)
    if args.expect == 'refused':
        if result.returncode == 0:
            raise SystemExit('Drill failed: reconcile accepted a lock taken by another machine')
        if 'different runner' not in result.stderr:
            raise SystemExit('Drill failed: reconcile refused for another reason: ' + result.stderr.strip()[-300:])
        if after_guard is None or after_lock is None or after_guard['ETag'] != guard_head['ETag'] or after_lock['ETag'] != lock_head['ETag']:
            raise SystemExit('Drill failed: a refused reconcile changed an object')
        print('PROVED refusal: reconcile refused the foreign lock with the reason "different runner"; the guard and the lock are untouched')
        # The drill's own planted objects, removed by exact version so the next case starts clean: the lock only if it is still the
        # planted one (ID and marker identity), the guard only if it still names this run.
        body = read_lock(args, lock)
        if body.get('ID') != expected or body.get('Who') != FOREIGN_WHO:
            raise SystemExit('Refusing to clean up a lock the drill did not plant')
        guard_body = json.loads(aws('s3', 'cp', 's3://%s/%s' % (args.bucket, guard), '-').stdout or '{}')
        if str(guard_body.get('run_id')) != str(args.current_run) or guard_body.get('repository') != args.repository:
            raise SystemExit('Refusing to clean up a guard this run did not take')
        for key, etag in ((lock, after_lock['ETag']), (guard, after_guard['ETag'])):
            aws('s3api', 'delete-object', '--bucket', args.bucket, '--key', key, '--if-match', etag, '--expected-bucket-owner', args.account)
        print('Removed the drill\'s own planted lock %s and retained guard by exact version' % expected)
    else:
        if result.returncode:
            raise SystemExit('Drill failed: reconcile refused a lock this run\'s own job took: ' + result.stderr.strip()[-300:])
        released = json.loads(Path(output).read_text())['released']
        if sorted(r['key'] for r in released) != sorted([guard, lock]):
            raise SystemExit('Drill failed: unexpected release set %s' % released)
        if [r.get('lock_id') for r in released if r['key'] == lock] != [expected]:
            raise SystemExit('Drill failed: reconcile released a lock other than the one planted')
        if head(args.bucket, args.account, guard) is not None or head(args.bucket, args.account, lock) is not None:
            raise SystemExit('Drill failed: an object is still present after the release')
        print('PROVED release: reconcile proved the lock\'s owner through exactly one completed hosted job, released lock %s and the guard, and both are gone' % expected)


def cleanup(args):
    """Remove only what this run's drill planted: a lock whose ID a hold phase reported, then the guard that names this run."""
    guard, lock, _ = keys(args.environment)
    planted = {i for i in (getattr(args, 'lock_ids', '') or '').split(',') if i}
    for kind in ('foreign', 'own'):
        marked = read_marker(args, kind)
        if marked:
            planted.add(marked)
    guard_head = head(args.bucket, args.account, guard)
    if guard_head is None:
        print('Nothing to clean up: no guard is present')
        return
    body = json.loads(aws('s3', 'cp', 's3://%s/%s' % (args.bucket, guard), '-').stdout or '{}')
    if str(body.get('run_id')) != str(args.current_run) or body.get('repository') != args.repository:
        print('The guard present is not this drill\'s; left alone')
        raise SystemExit(1)
    lock_head = head(args.bucket, args.account, lock)
    if lock_head is not None:
        info = read_lock(args, lock)
        if info.get('ID') not in planted:
            print('The lock present is not one this drill planted (no job output and no marker names its ID): it is ambiguous, so it and the guard '
                  'are left alone. See "Recovering the planted lock\'s ID" in scripts/operations/lock_drill.py.')
            raise SystemExit(1)
        aws('s3api', 'delete-object', '--bucket', args.bucket, '--key', lock, '--if-match', lock_head['ETag'], '--expected-bucket-owner', args.account)
    aws('s3api', 'delete-object', '--bucket', args.bucket, '--key', guard, '--if-match', guard_head['ETag'], '--expected-bucket-owner', args.account)
    print('Cleaned up what this drill left (it was still present: the drill did not complete)')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('precheck', 'hold-command', 'check', 'cleanup'))
    p.add_argument('--environment', required=True)
    p.add_argument('--bucket', required=True)
    p.add_argument('--account', required=True)
    p.add_argument('--repository')
    p.add_argument('--current-run')
    p.add_argument('--kind', choices=('foreign', 'own'))
    p.add_argument('--expect', choices=('refused', 'released'))
    p.add_argument('--own-job-prefix')
    p.add_argument('--expected-lock-id')
    p.add_argument('--lock-ids', default='')
    args = p.parse_args()
    {'precheck': precheck, 'hold-command': plant_and_stay, 'check': check, 'cleanup': cleanup}[args.mode](args)


if __name__ == '__main__':
    main()

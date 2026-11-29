#!/usr/bin/env python3
"""Release a guard and Terraform lock that one finished Actions run left behind.

with_guard.py retains the environment guard when its command leaves processes
running, and a killed Terraform apply keeps its S3 lockfile. A GitHub-hosted
runner is discarded when its job ends, so once the owning run is completed
those processes no longer exist. This proves that, then deletes only the exact
objects that run created, each with a conditional delete.
"""
import argparse
import datetime
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import identifiers, operation_scope

WORKFLOW = '.github/workflows/sandbox-kit-reference-stages.yml'
ORCHESTRATOR = '.github/workflows/sandbox-kit-orchestrator.yml'
RETAINED = 'Guard retained: reconcile running processes before releasing it'
LAYERS = {'mosip': 'mosip', 'platform': 'platform', 'observation': 'platform', 'capacity': 'machines'}


def when(value):
    value = re.sub(r'\.(\d{1,5})(?=(?:Z|[+-]\d{2}:\d{2})$)',
                   lambda match: '.' + match.group(1).ljust(6, '0'), value)
    return datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))


def check_run(run, repository, current):
    if run.get('id') == current:
        raise ValueError('A run cannot reconcile its own guard')
    if run.get('repository', {}).get('full_name') != repository or run.get('path') not in (WORKFLOW, ORCHESTRATOR):
        raise ValueError('Guard owner must be a run of the reference stage workflow or the orchestrator in this repository')
    if run.get('status') != 'completed':
        raise ValueError('Guard owner run is still active; its processes may still be running')
    return when(run['run_started_at']), when(run['updated_at'])


def active_other_jobs(jobs, own_prefix):
    """Jobs of the run that may still have a process: in progress, or queued with a runner already assigned.
    Jobs still waiting on `needs` have no runner and are not active. The closing job itself is excluded."""
    return [j.get('name') for j in jobs
            if j.get('status') != 'completed' and not str(j.get('name', '')).startswith(own_prefix)
            and (j.get('status') == 'in_progress' or j.get('runner_id') is not None or j.get('runner_name'))]


def fetch_jobs(call, repository, run_id, per_page=100, max_pages=50):
    """Every job of a run. Fails closed: the pages must add up to the API's own total, or nothing is returned."""
    jobs, total = [], None
    for page in range(1, max_pages + 1):
        data = json.loads(call(['gh', 'api', 'repos/%s/actions/runs/%s/jobs?per_page=%d&page=%d' % (repository, run_id, per_page, page)]))
        rows = data.get('jobs')
        if not isinstance(rows, list) or not isinstance(data.get('total_count'), int):
            raise ValueError('The jobs listing is malformed')
        total = data['total_count'] if total is None else total
        if data['total_count'] != total:
            raise ValueError('The jobs listing changed while it was read')
        jobs.extend(rows)
        if len(jobs) >= total or not rows:
            break
    if len(jobs) != total:
        raise ValueError('The jobs listing is incomplete (%d of %d); its guard cannot be shown stale' % (len(jobs), total))
    return jobs


def lock_is_this_guards(info, guard_body, lock_key, jobs, own_prefix=''):
    """Prove a Terraform lock was left by the process tree of the guard holder, or refuse.

    `Who` is `user@host`: it names a machine, not a process, and a runner name or prefix matches many. So it is only one link
    of a chain, and the chain fails closed on any gap:
      1. the lock's `Who` equals, exactly, the identity the holder recorded in the guard it wrote;
      2. the guard names the runner that wrote it, and exactly ONE job of the (complete) job list ran on that runner;
         two jobs on one runner name, or none, is ambiguous;
      3. that runner is GitHub-hosted (one job per discarded VM), so no later job can share the host and its `Who`;
      4. that job has completed, so no process of it survives, and it is not the closing job;
      5. the lock names this state and was created inside that job's own start-to-end window, not merely the run's.
    The guard is itself exclusive (a conditional create), so no other holder could have started Terraform in between."""
    who = guard_body.get('terraform_who')
    runner = guard_body.get('runner_name')
    if not isinstance(who, str) or '@' not in who or not isinstance(runner, str) or not runner:
        raise ValueError('The guard does not record the Terraform identity and runner; the lock owner cannot be proven')
    if info.get('Who') != who:
        raise ValueError('A Terraform lock was taken by a different runner than the guard holder')
    matches = [j for j in jobs if j.get('runner_name') == runner]
    if len(matches) != 1:
        raise ValueError('The guard holder does not map to exactly one job of the run (%d); the lock owner is ambiguous' % len(matches))
    job = matches[0]
    if job.get('runner_group_name') != 'GitHub Actions':
        raise ValueError('The guard holder did not run on a GitHub-hosted runner; its host name is not exclusive')
    if job.get('status') != 'completed' or (own_prefix and str(job.get('name', '')).startswith(own_prefix)):
        raise ValueError('The guard holder job is not a completed earlier job')
    if not job.get('started_at') or not job.get('completed_at'):
        raise ValueError('The guard holder job has no recorded window')
    if info.get('Path', '').split('/', 1)[-1] != lock_key[:-len('.tflock')]:
        raise ValueError('A Terraform lock names a different state')
    slack = datetime.timedelta(minutes=2)
    if not (when(job['started_at']) - slack <= when(info['Created']) <= when(job['completed_at']) + slack):
        raise ValueError('A Terraform lock was not taken during the guard holder job')


def reconcile_same_run(run, jobs, repository, current, own_prefix, environment, objects, delete, now,
                       layers=('machines', 'platform', 'mosip')):
    """Release the guard and Terraform locks an earlier job of THIS orchestrator run left behind when it was cancelled.

    A GitHub-hosted runner is discarded when its job ends, so a job of this run that has completed has no process left.
    The closing teardown job needs every earlier job completed (`needs`), so the proof is: the guard names this run, this
    run is the orchestrator in this repository, and the only job still in progress is the closing job itself (its name
    starts with `own_prefix`). Only the exact objects are deleted, each with a conditional delete; a guard that names any
    other run, or no run, is never touched here."""
    names = identifiers(environment)
    if run.get('id') != current or run.get('repository', {}).get('full_name') != repository or run.get('path') != ORCHESTRATOR:
        raise ValueError('Same-run reconciliation is for the orchestrator run itself')
    others = active_other_jobs(jobs, own_prefix)
    if others:
        raise ValueError('Another job of this run is still in progress; its guard is not stale')
    guard = objects(names['guard_key'])
    if guard is None:
        return {'owner_run': current, 'released': []}
    body = json.loads(guard['body'] or '{}')
    if str(body.get('run_id')) != str(current) or body.get('repository') != repository:
        raise ValueError('The retained guard does not name this run')
    start = when(run['run_started_at'])
    if guard['modified'] < start - datetime.timedelta(minutes=2) or guard['modified'] > now:
        raise ValueError('The retained guard was not written during this run')
    released = []
    for layer in layers:
        lock_key = names['state_prefix'] + '/' + layer + '/terraform.tfstate.tflock'
        lock = objects(lock_key)
        if lock is None:
            continue
        lock_is_this_guards(json.loads(lock['body']), body, lock_key, jobs, own_prefix)
        info = json.loads(lock['body'])
        delete(lock_key, lock['etag'])
        released.append({'key': lock_key, 'lock_id': info.get('ID')})
    delete(names['guard_key'], guard['etag'])
    released.append({'key': names['guard_key']})
    return {'owner_run': current, 'released': released}


# Kit workflows outside the `sandbox-kit-` names that take the environment guard (private repository only): a guard they leave behind is released like any other.
OTHER_GUARD_OWNERS = ('.github/workflows/diagnostic_dev-app.yml',)


def reconcile_completed_run(run, jobs, repository, current, environment, objects, delete, now, layers=('machines', 'platform', 'mosip')):
    """Release the guard and Terraform locks a run that has ENDED left behind (a destroy that was cancelled or lost its runner).

    The guard must name that run; the run must be a Kit workflow run of this repository with every job completed, so on hosted runners no process of it survives;
    every lock must be proven to belong to the guard holder (`lock_is_this_guards`). Everything is proven before anything is deleted, each delete conditional."""
    names = identifiers(environment)
    guard = objects(names['guard_key'])
    if guard is None:
        return {'owner_run': None, 'released': []}
    body = json.loads(guard['body'] or '{}')
    if str(body.get('run_id')) != str(run.get('id')) or run.get('id') == current or body.get('repository') != repository:
        raise ValueError('The retained guard does not name this ended run')
    path = str(run.get('path', '')).split('@')[0]
    if run.get('repository', {}).get('full_name') != repository or not (path.startswith('.github/workflows/sandbox-kit-') or path in OTHER_GUARD_OWNERS):
        raise ValueError('Guard owner must be a Kit workflow run of this repository')
    if run.get('status') != 'completed' or any(job.get('status') != 'completed' for job in jobs):
        raise ValueError('Guard owner run is still active; its processes may still be running')
    if not when(run['created_at']) - datetime.timedelta(minutes=2) <= guard['modified'] <= min(now, when(run['updated_at']) + datetime.timedelta(minutes=2)):
        raise ValueError('The retained guard was not written during the owner run')
    proven = []
    for layer in layers:
        lock_key = names['state_prefix'] + '/' + layer + '/terraform.tfstate.tflock'
        lock = objects(lock_key)
        if lock is None:
            continue
        info = json.loads(lock['body'])
        lock_is_this_guards(info, body, lock_key, jobs)
        proven.append((lock_key, lock['etag'], info.get('ID')))
    released = []
    for lock_key, etag, lock_id in proven:
        delete(lock_key, etag)
        released.append({'key': lock_key, 'lock_id': lock_id})
    delete(names['guard_key'], guard['etag'])
    released.append({'key': names['guard_key']})
    return {'owner_run': run['id'], 'released': released}


def command(argv):
    result = subprocess.run(argv, capture_output=True, text=True)
    if result.returncode: raise RuntimeError(' '.join(argv[:3]) + ' failed: ' + result.stderr.strip())
    return result.stdout


def s3_access(bucket, account):
    """(objects, delete) over the lock bucket: objects(key) is None only when AWS answers not found."""
    def objects(key):
        head = subprocess.run(['aws', 's3api', 'head-object', '--bucket', bucket, '--key', key, '--expected-bucket-owner', account, '--output', 'json'], capture_output=True, text=True)
        if head.returncode:
            if 'Not Found' in head.stderr or '404' in head.stderr: return None
            raise RuntimeError('head-object failed: ' + head.stderr.strip())
        meta = json.loads(head.stdout)
        body = command(['aws', 's3', 'cp', f's3://{bucket}/{key}', '-'])
        return {'etag': meta['ETag'], 'modified': when(meta['LastModified']), 'body': body}

    def delete(key, etag):
        command(['aws', 's3api', 'delete-object', '--bucket', bucket, '--key', key, '--if-match', etag, '--expected-bucket-owner', account])
    return objects, delete


def reconcile_dead_owner(environment, current, *, call=command, access=s3_access, listed=None, now=None):
    """Find the run the environment guard names and release what it left, or raise. Absence comes from the exact-key listing of the read-only guard check."""
    import guard_check
    scope = operation_scope(environment)
    listed = listed or guard_check.present
    read, delete = access(scope['bucket'], scope['account'])

    def objects(key):
        return read(key) if listed(scope['bucket'], key) else None
    guard = objects(identifiers(environment)['guard_key'])
    if guard is None:
        return {'owner_run': None, 'released': []}
    owner = str(json.loads(guard['body'] or '{}').get('run_id'))
    if not re.fullmatch(r'[0-9]{1,20}', owner):
        raise ValueError('The retained guard names no run')
    run = json.loads(call(['gh', 'api', f"repos/{scope['repository']}/actions/runs/{owner}"]))
    return reconcile_completed_run(run, fetch_jobs(call, scope['repository'], int(owner)), scope['repository'], current, environment, objects, delete,
                                   now or datetime.datetime.now(datetime.timezone.utc))


def within(moment, window, slack=datetime.timedelta(minutes=2)):
    start, end = window
    return start - slack <= moment <= end + slack


def reconcile(stage, run, repository, current, stage_log, objects, delete, environment, jobs=None):
    """The guard and state keys are those of the registered `environment`.
    objects(key) -> None or {'etag', 'modified', 'body'}; delete(key, etag) removes exactly that version."""
    names = identifiers(environment)
    guard_key = names['guard_key']
    window = check_run(run, repository, current)
    if RETAINED not in stage_log:
        raise ValueError('Owner run did not report a retained guard')
    released = []
    guard = objects(guard_key)
    if guard is None:
        raise ValueError('No retained guard is present')
    if not within(guard['modified'], window):
        raise ValueError('Retained guard was not written by the owner run')
    lock_key = names['state_prefix'] + '/' + LAYERS[stage] + '/terraform.tfstate.tflock'
    lock = objects(lock_key)
    if lock is not None:
        body = json.loads(guard['body'] or '{}')
        if str(body.get('run_id')) != str(run['id']) or body.get('repository') != repository:
            raise ValueError('The retained guard does not name the owner run')
        lock_is_this_guards(json.loads(lock['body']), body, lock_key, jobs or [])
        info = json.loads(lock['body'])
        delete(lock_key, lock['etag'])
        released.append({'key': lock_key, 'lock_id': info.get('ID')})
    delete(guard_key, guard['etag'])
    released.append({'key': guard_key})
    return {'owner_run': run['id'], 'released': released}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--environment', required=True, help='registered environment id from sandbox-kit.config.json')
    p.add_argument('--bucket', required=True)
    p.add_argument('--account', required=True)
    p.add_argument('--repository', required=True)
    p.add_argument('--current-run', type=int, required=True)
    p.add_argument('--owner-run', type=int)
    p.add_argument('--stage', choices=sorted(LAYERS))
    p.add_argument('--same-run', action='store_true', help='release what an earlier, cancelled job of this orchestrator run left')
    p.add_argument('--own-job-prefix', help='name prefix of the closing job, the only job allowed to be running (with --same-run)')
    p.add_argument('--output', required=True)
    a = p.parse_args()
    if a.same_run == bool(a.owner_run or a.stage) or (a.same_run and not a.own_job_prefix) or (not a.same_run and not (a.owner_run and a.stage)):
        p.error('Use either --owner-run and --stage, or --same-run with --own-job-prefix')
    try:
        scope = operation_scope(a.environment)
    except ValueError as error:
        p.error(str(error))
    if (a.account, a.bucket, a.repository) != (scope['account'], scope['bucket'], scope['repository']):
        p.error('Account, lock bucket and repository must be the registered ones for this environment')
    state_prefix = identifiers(a.environment)['state_prefix']

    call = command
    if a.same_run:
        objects, _ = s3_access(a.bucket, a.account)
        if objects(identifiers(a.environment)['guard_key']) is None:      # the usual case: nothing was left, so nothing about GitHub needs to be proven
            result = {'owner_run': a.current_run, 'released': []}
            Path(a.output).parent.mkdir(parents=True, exist_ok=True)
            Path(a.output).write_text(json.dumps(result, indent=2))
            print(json.dumps(result))
            return None
    if a.same_run:
        run = json.loads(call(['gh', 'api', f'repos/{a.repository}/actions/runs/{a.current_run}']))
        jobs = fetch_jobs(call, a.repository, a.current_run)
    else:
        run = json.loads(call(['gh', 'api', f'repos/{a.repository}/actions/runs/{a.owner_run}']))
        stage_log = call(['aws', 's3', 'cp', f's3://{a.bucket}/{state_prefix}/runs/{a.owner_run}/stage.log', '-'])
        jobs = fetch_jobs(call, a.repository, a.owner_run)

    objects, delete = s3_access(a.bucket, a.account)

    if a.same_run and run.get('path') != ORCHESTRATOR:
        # A hand-dispatched teardown has no earlier jobs of its own run to reconcile; nothing is touched.
        result = {'owner_run': a.current_run, 'released': [], 'skipped': 'not an orchestrator run'}
    elif a.same_run:
        result = reconcile_same_run(run, jobs, a.repository, a.current_run, a.own_job_prefix, a.environment, objects, delete,
                                    datetime.datetime.now(datetime.timezone.utc))
    else:
        result = reconcile(a.stage, run, a.repository, a.current_run, stage_log, objects, delete, a.environment, jobs)
    Path(a.output).parent.mkdir(parents=True, exist_ok=True)
    Path(a.output).write_text(json.dumps(result, indent=2))
    print(json.dumps(result))


if __name__ == '__main__':
    raise SystemExit(main())

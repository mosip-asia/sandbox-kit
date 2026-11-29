#!/usr/bin/env python3
"""What was last checked on a deployment, and in which operational state.

A deployment is checked (workload verification, browser journey) many times: at deploy, after every resume, on `verify`. Chain state records that the deploy reached
`verified`; it cannot say whether that still describes the environment. Each check therefore leaves one write-once record naming the deployment and the operational
state it saw: how many pause or resume attempts had started applying, and when each host last started (which also changes when someone stops and starts a host
outside the Kit; a reboot does not change it and is not detected). `status` reports a result as current only while both still match.

`mark` runs before a check does anything that can fail: it captures the state and records the check as `incomplete`, which replaces any older result. `record` writes
the outcome against that mark. A check that is cancelled, lost or cannot write its outcome therefore never leaves an older pass looking current. Neither command
authorizes anything.
"""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys
import time

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_state_store
import chain_store_aws_cli
import kit_environments as ke

KINDS = ('workloads', 'browser-journey')
OUTCOMES = ('passed', 'failed')
STARTED = 'incomplete'
MARK_PAUSES = (5, 20)                    # `mark` is required, so a passing store or EC2 failure is retried before it fails the job
POWER_STAGES = ('pause', 'resume')
FIELDS = frozenset({'schema', 'environment', 'chain_id', 'deployment_generation', 'kind', 'outcome', 'run_id', 'run_attempt', 'commit', 'recorded_at',
                    'power_changes', 'host_starts'})
MAX_BYTES = 64 * 1024


class RecordUnreadable(ValueError):
    """A record that exists but cannot be trusted. It is never reported as absent."""


def power_changes(state):
    """Pause and resume attempts that started applying: each may have stopped or started hosts, so a check made before it no longer describes the environment."""
    return sum(1 for stage in POWER_STAGES for history in state['stages'].get(stage, []) if 'applying' in history)


def host_reader(environment, config):
    """[(instance id, state name, last start time)] of the environment's own hosts, terminated ones and the shared VPN host left out."""
    def read():
        result = subprocess.run(['aws', '--no-cli-pager', '--region', config['aws']['region'], 'ec2', 'describe-instances', '--filters',
                                 'Name=tag:KitEnvironment,Values=' + environment, 'Name=instance-state-name,Values=pending,running,stopping,stopped',
                                 '--output', 'json'], capture_output=True, text=True, timeout=300)
        if result.returncode:
            raise RuntimeError('The instance states could not be read')
        return [(instance['InstanceId'], instance['State']['Name'], instance['LaunchTime'])
                for reservation in json.loads(result.stdout)['Reservations'] for instance in reservation['Instances']
                if {tag['Key']: tag['Value'] for tag in instance.get('Tags', [])}.get('KitRole') != 'wireguard']
    return read


def operational_state(state, hosts):
    return {'power_changes': power_changes(state), 'host_starts': sorted('%s@%s' % (identity, started) for identity, _, started in hosts)}


def _prefix(environment, chain_id, kind):
    if kind not in KINDS:
        raise ValueError('Unknown kind of check')
    return 'environments/%s/chains/%s/verifications/%s/' % (environment, chain_id, kind)


def _chain_state(environment, chain_id, store):
    return chain_state_store.ChainStateStore(store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id,
                                             storage_protection_verifier=store.storage_protection_verifier).read()[0]


def _key(environment, chain_id, kind, run_id, run_attempt, outcome):
    return _prefix(environment, chain_id, kind) + '%s-%d%s.json' % (run_id, int(run_attempt), '-started' if outcome == STARTED else '')


def _write(store, body):
    key = _key(body['environment'], body['chain_id'], body['kind'], body['run_id'], body['run_attempt'], body['outcome'])
    store.client.put_object(Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Key=key, ContentType='application/json', IfNoneMatch='*',
                            Body=(json.dumps(body, sort_keys=True) + '\n').encode(), ServerSideEncryption='aws:kms', SSEKMSKeyId=store.kms_key_arn)


def _body(marked, kind, outcome, run_id, run_attempt, commit, now):
    if not str(run_id).isdigit() or not str(run_attempt).isdigit():
        raise ValueError('A run and attempt number are required')
    return {'schema': 1, 'environment': marked['environment'], 'chain_id': marked['chain_id'], 'deployment_generation': marked['deployment_generation'], 'kind': kind,
            'outcome': outcome, 'run_id': str(run_id), 'run_attempt': int(run_attempt), 'commit': commit,
            'recorded_at': now.astimezone(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z'),
            'power_changes': marked['power_changes'], 'host_starts': marked['host_starts']}


def mark(environment, chain_id, kind, *, store, hosts, run_id, run_attempt, commit, now):
    """Capture the state a check is about to look at and record the check as started. Returns the capture `record` needs."""
    state = _chain_state(environment, chain_id, store)
    marked = {'environment': environment, 'chain_id': chain_id, 'deployment_generation': state['deployment_generation'], **operational_state(state, hosts())}
    _write(store, _body(marked, kind, STARTED, run_id, run_attempt, commit, now))
    return marked


def record(environment, chain_id, kind, outcome, marked, *, store, run_id, run_attempt, commit, now):
    """Write one outcome against the state captured by `mark`. Write-once: a second outcome for the same run attempt is refused by the store."""
    if outcome not in OUTCOMES or marked.get('environment') != environment or marked.get('chain_id') != chain_id:
        raise ValueError('The outcome or the captured state does not belong to this check')
    body = _body(marked, kind, outcome, run_id, run_attempt, commit, now)
    _write(store, body)
    return body


def latest(environment, chain_id, kind, *, store):
    """The newest record of this kind, or None when none was ever written. An incomplete listing or an unreadable record raises."""
    prefix = _prefix(environment, chain_id, kind)
    arguments = {'Bucket': store.bucket, 'ExpectedBucketOwner': store.account_id}
    keys, marker = set(), {}
    for _ in range(20):
        page = store.client.list_object_versions(**arguments, Prefix=prefix, **marker)
        keys.update(row['Key'] for row in page.get('Versions', []) if row.get('IsLatest') and str(row.get('Key', '')).startswith(prefix))
        if page.get('IsTruncated', False) is False:
            break
        marker = {'KeyMarker': page.get('NextKeyMarker'), 'VersionIdMarker': page.get('NextVersionIdMarker')}
        if page.get('IsTruncated') is not True or not all(marker.values()):
            raise RecordUnreadable('The record listing is incomplete')
    else:
        raise RecordUnreadable('The record listing is incomplete')
    found = []
    for key in keys:
        stream = store.client.get_object(**arguments, Key=key)['Body']
        try:
            raw = stream.read(MAX_BYTES + 1)
        finally:
            if hasattr(stream, 'close'):
                stream.close()
        try:
            value = json.loads(raw)
            if (len(raw) > MAX_BYTES or set(value) != FIELDS or value['environment'] != environment or value['chain_id'] != chain_id or
                    value['kind'] != kind or value['outcome'] not in OUTCOMES + (STARTED,) or
                    key != _key(environment, chain_id, kind, value['run_id'], value['run_attempt'], value['outcome'])):
                raise ValueError('differs')
        except Exception:
            raise RecordUnreadable('A verification record differs from its location') from None
        found.append(value)
    return max(found, key=lambda value: (value['recorded_at'], int(value['run_id']), value['run_attempt'], value['outcome'] != STARTED)) if found else None


def assess(value, state, hosts):
    """{'state': 'passed'|'failed'|'incomplete'|'stale'|'not run'|'hosts not running', ...}: what the newest record says about the environment as it is now."""
    if value is None:
        return {'state': 'not run'}
    found = {'run_id': value['run_id'], 'commit': value['commit'], 'recorded_at': value['recorded_at'], 'outcome': value['outcome']}
    current = operational_state(state, hosts)
    if not hosts or any(name != 'running' for _, name, _ in hosts):
        found['state'] = 'hosts not running'
    elif (value['deployment_generation'] != state['deployment_generation'] or
          any(value[name] != current[name] for name in ('power_changes', 'host_starts'))):
        found['state'] = 'stale'
    else:
        found['state'] = value['outcome']
    return found


def mark_or_explain(environment, chain_id, kind, *, store, hosts, sleep=time.sleep, **run):
    """`mark`, retried. When it still fails and no check of this kind was ever recorded for the deployment, there is no older result that could look current: return None
    so that a first verification does not destroy a finished deploy over a record. Otherwise raise."""
    for pause in MARK_PAUSES + (None,):
        try:
            return mark(environment, chain_id, kind, store=store, hosts=hosts, **run)
        except Exception as error:
            if chain_store_aws_cli.error_code(error) in ('PreconditionFailed', '412'):
                state = _chain_state(environment, chain_id, store)        # this run attempt's start was written and its answer lost
                return {'environment': environment, 'chain_id': chain_id, 'deployment_generation': state['deployment_generation'],
                        **operational_state(state, hosts())}
            if pause is not None:
                sleep(pause)
                continue
            if latest(environment, chain_id, kind, store=store) is None:
                return None
            raise


def main(argv=None, *, store=None, hosts=None, env=None, sleep=time.sleep):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('mark', 'record'))
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--mark', required=True, help='the file `mark` writes and `record` reads')
    parser.add_argument('--kind', choices=KINDS, required=True)
    parser.add_argument('--outcome', choices=OUTCOMES)
    args = parser.parse_args(argv)
    env = os.environ if env is None else env
    os.umask(0o077)
    try:
        config = ke.load()
        store = store or dispatch.authorization_store(args.environment, config)
        run = {'run_id': env['GITHUB_RUN_ID'], 'run_attempt': env.get('GITHUB_RUN_ATTEMPT', '1'), 'commit': env['GITHUB_SHA'],
               'now': dt.datetime.now(dt.timezone.utc)}
        if args.command == 'mark':
            value = mark_or_explain(args.environment, args.chain_id, args.kind, store=store, hosts=hosts or host_reader(args.environment, config), sleep=sleep, **run)
            if value is None:
                print('::warning title=Check not recorded::No earlier result exists; status will report this check as not run until it is repeated.')
                return 0
            Path(args.mark).write_text(json.dumps(value, sort_keys=True) + '\n')
        else:
            if not args.outcome:
                raise ValueError('record needs an outcome')
            value = record(args.environment, args.chain_id, args.kind, args.outcome, json.loads(Path(args.mark).read_text()), store=store, **run)
    except Exception as failure:
        code = chain_store_aws_cli.error_code(failure)
        parser.error('Verification record failed closed (%s)' % (code if code else type(failure).__name__))
    print(json.dumps(value, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

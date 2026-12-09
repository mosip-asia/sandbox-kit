#!/usr/bin/env python3
"""Stop the shared VPN access gateway when no environment needs it, and start it again before one does.

The gateway is one EC2 instance of the shared base (tags `KitSharedBase=<base>` and `KitRole=wireguard`). Stopping it ends its compute charge; its disk, its keys, the registered
peers and its own Elastic IP (the endpoint every runner secret and issued VPN configuration names) stay. Nothing here terminates, replaces, re-addresses or reconfigures it:

* `stop` refuses unless every registered environment is shown not deployed (none or released, each read under that environment's own role, as `chain_start` does before a deploy),
  and then stops that one instance and waits until it is stopped;
* `release` is the stop a deploy that ended before taking ownership of its environment runs: the same checks and the same stop, except that an environment shown as deployed
  (this deploy got far enough, or another one is up) is not an error: the gateway then simply stays running for it;
* `start` starts it if it is stopped and waits until it is running, its Elastic IP is attached to it, and the SSM agent reports online, so the next step can reach it;
* `state` only reads.

Every failure carries a fixed code and no value from AWS. The role this runs under may only describe, start and stop the instance carrying those tags (terraform/bootstrap/shared-gateway-policy.tf).
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

CODES = {
    'gateway_not_found': 'No shared VPN gateway instance was found for this shared base.',
    'gateway_ambiguous': 'More than one instance claims to be the shared VPN gateway; nothing was changed.',
    'gateway_unreadable': 'The shared VPN gateway could not be read.',
    'gateway_wrong_state': 'The shared VPN gateway is in a state this operation does not handle (it is starting up or being removed).',
    'gateway_not_settled': 'The shared VPN gateway did not reach the expected state in time.',
    'gateway_not_ready': 'The shared VPN gateway is running but its management agent is not online yet.',
    'gateway_address_mismatch': "The shared VPN gateway's Elastic IP is not attached to it, so stopping or starting it would change its endpoint.",
    'environment_deployed': 'An environment is still deployed, so the shared VPN gateway stays running.',
    'environment_unreadable': 'An environment could not be shown to be not deployed, so the shared VPN gateway stays running.',
    'runs_unreadable': 'The orchestrator runs could not be listed, so it is not known whether a deploy is under way; the shared VPN gateway stays running.',
}
WAIT_SECONDS, POLL_SECONDS = 300, 10                      # for each of: stopping to settle, running, the agent online (the workflow's own limit leaves room for all three, and for a busy guard)
ORCHESTRATOR = 'sandbox-kit-orchestrator.yml'
STATUSES = ('in_progress', 'queued', 'waiting', 'pending')              # `pending` is a run held behind a concurrency group
STARTING = ('deploy', 'start')                                         # the operations that start the gateway; the run title is `Orchestrator | <operation> | <profile>`


class Refused(ValueError):
    def __init__(self, code):
        super().__init__(CODES[code])
        self.code = code


def _tags(row):
    return {tag['Key']: tag['Value'] for tag in row.get('Tags') or []}


def find(aws, base_id):
    """The one gateway instance of this shared base. A terminated instance is not a gateway; none or several refuse."""
    try:
        found = aws('ec2', 'describe-instances', '--filters', 'Name=tag:KitSharedBase,Values=' + base_id, 'Name=tag:KitRole,Values=wireguard',
                    'Name=instance-state-name,Values=pending,running,stopping,stopped')
    except Exception:
        raise Refused('gateway_unreadable') from None
    rows = [row for reservation in found.get('Reservations', []) for row in reservation.get('Instances', [])
            if _tags(row).get('KitSharedBase') == base_id and _tags(row).get('KitRole') == 'wireguard']
    if not rows:
        raise Refused('gateway_not_found')
    if len(rows) > 1:
        raise Refused('gateway_ambiguous')
    row = rows[0]
    return {'id': row['InstanceId'], 'state': row['State']['Name'], 'public_ip': row.get('PublicIpAddress')}


def _wait(aws, base_id, wanted, sleep, seconds):
    for _ in range(max(1, seconds // POLL_SECONDS)):
        gateway = find(aws, base_id)
        if gateway['state'] == wanted:
            return gateway
        sleep(POLL_SECONDS)
    raise Refused('gateway_not_settled')


def stop(aws, base_id, sleep=time.sleep, seconds=WAIT_SECONDS):
    """Stop the gateway. Already stopped (or stopping) is success; a gateway that is starting is not stopped halfway."""
    gateway = find(aws, base_id)
    if gateway['state'] == 'pending':
        raise Refused('gateway_wrong_state')
    if gateway['state'] == 'running':
        _address_attached(aws, base_id, gateway)           # a gateway without its own address would come back at a different one: the endpoint of every runner secret and issued VPN config
        try:
            aws('ec2', 'stop-instances', '--instance-ids', gateway['id'])
        except Exception:
            raise Refused('gateway_unreadable') from None
    gateway = _wait(aws, base_id, 'stopped', sleep, seconds)
    return {'id': gateway['id'], 'state': 'stopped'}


def _address_attached(aws, base_id, gateway):
    """The Elastic IP tagged for this shared base's gateway is on this instance and is the address the instance reports."""
    try:
        found = aws('ec2', 'describe-addresses', '--filters', 'Name=tag:KitSharedBase,Values=' + base_id, 'Name=tag:KitRole,Values=wireguard')
    except Exception:
        raise Refused('gateway_unreadable') from None
    rows = [row for row in found.get('Addresses', []) if _tags(row).get('KitSharedBase') == base_id and _tags(row).get('KitRole') == 'wireguard']
    if len(rows) != 1 or rows[0].get('InstanceId') != gateway['id'] or not gateway.get('public_ip') or rows[0].get('PublicIp') != gateway['public_ip']:
        raise Refused('gateway_address_mismatch')
    return rows[0]['PublicIp']


def _agent_online(aws, gateway):
    try:
        found = aws('ssm', 'describe-instance-information', '--filters', 'Key=InstanceIds,Values=' + gateway['id'])
    except Exception:
        raise Refused('gateway_unreadable') from None
    return any(row.get('InstanceId') == gateway['id'] and row.get('PingStatus') == 'Online' for row in found.get('InstanceInformationList', []))


def start(aws, base_id, sleep=time.sleep, seconds=WAIT_SECONDS):
    """Start the gateway if it is stopped, then wait until it is running with its own address and its agent online. Already running is success."""
    gateway = find(aws, base_id)
    if gateway['state'] == 'stopping':
        gateway = _wait(aws, base_id, 'stopped', sleep, seconds)
    if gateway['state'] == 'stopped':
        try:
            aws('ec2', 'start-instances', '--instance-ids', gateway['id'])
        except Exception:
            raise Refused('gateway_unreadable') from None
    gateway = _wait(aws, base_id, 'running', sleep, seconds)
    address = _address_attached(aws, base_id, gateway)
    for _ in range(max(1, seconds // POLL_SECONDS)):
        if _agent_online(aws, gateway):
            return {'id': gateway['id'], 'state': 'running', 'public_ip': address}
        sleep(POLL_SECONDS)
    raise Refused('gateway_not_ready')


def require_none_deployed(config, read_other):
    """Refuse unless every registered environment is shown to be not deployed. An environment that cannot be read counts as deployed."""
    for environment in sorted(config['environments']):
        try:
            found = read_other(environment, config)
        except Exception:
            raise Refused('environment_unreadable') from None
        if found not in ('none', 'released'):
            raise Refused('environment_deployed')


def deploys_in_flight(repository, current_run, run=subprocess.run):
    """The ids of the orchestrator's deploy (or start) runs, other than this one, that are queued, waiting, pending behind a concurrency group or working. A deploy starts the gateway before it takes ownership of its environment, so for a while no environment shows as
    deployed although one is about to be: stopping the gateway then would strand it. Unreadable counts as a deploy in flight (the caller refuses)."""
    found = set()
    for status in STATUSES:
        try:
            done = run(['gh', 'api', '--paginate', 'repos/%s/actions/workflows/%s/runs?status=%s&per_page=100' % (repository, ORCHESTRATOR, status), '--jq', '.workflow_runs[]|"\\(.id) \\(.display_title)"'],
                       capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            raise Refused('runs_unreadable') from None
        if done.returncode:
            raise Refused('runs_unreadable')
        for line in done.stdout.splitlines():
            number, _, title = line.partition(' ')
            tokens = [token.strip() for token in title.split('|')]
            if number.isdigit() and number != str(current_run) and len(tokens) >= 3 and tokens[0] == 'Orchestrator' and tokens[1] in STARTING:
                found.add(number)
    return sorted(found)


def main(argv=None, aws=None, read_other=None, sleep=time.sleep, in_flight=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('state', 'stop', 'release', 'start'))
    args = parser.parse_args(argv)
    import kit_environments as ke
    config = ke.load()
    region, base = config['aws']['region'], config['shared_base']['id']
    if aws is None:
        from vpn_access import aws_cli                                          # one AWS caller for every read in the kit
        aws = aws_cli(region)
    try:
        if args.mode == 'state':
            result = find(aws, base)
        elif args.mode in ('stop', 'release'):
            if read_other is None:
                from chain_start import read_other_deployment as read_other
            deployed = False
            try:
                require_none_deployed(config, read_other)                       # before anything is touched
            except Refused as refused:
                if args.mode != 'release' or refused.code != 'environment_deployed':
                    raise
                deployed = True
            if in_flight is None:
                in_flight = deploys_in_flight
            waiting = [] if deployed else in_flight(os.environ.get('GITHUB_REPOSITORY', ''), os.environ.get('GITHUB_RUN_ID', ''))
            if deployed:                                                        # `release` only: an environment owns the gateway now
                print('The shared VPN gateway stays running: an environment is deployed.')
                result = {'state': 'kept-running'}
            elif waiting:                                                         # a deploy that has not taken ownership yet needs the gateway: leave it running; that deploy's own release (when it ends without an environment) or the destroy of its environment stops it
                print('The shared VPN gateway stays running: a deploy is under way (run %s).' % ', '.join(waiting))
                result = {'state': 'kept-running'}
            else:
                result = stop(aws, base, sleep)
        else:
            result = start(aws, base, sleep)
    except Refused as refused:
        print('::error title=%s::%s Nothing else was changed.' % (refused.code, CODES[refused.code]))
        return 1
    print(json.dumps({'gateway': result['state'], 'mode': args.mode}, sort_keys=True))
    output = os.environ.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('gateway=%s\n' % result['state'])
    return 0


if __name__ == '__main__':
    sys.exit(main())

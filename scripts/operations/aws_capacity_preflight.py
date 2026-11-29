#!/usr/bin/env python3
"""Check live EC2 creation permissions with non-mutating AWS DryRun requests.

The checks derive names, tags and placement from the reviewed plan, so they apply
to either profile's shared EC2 owners without fixed topology or environment names.
They do not enable a profile or prove RunInstances, capacity or application readiness.
"""
import argparse
import base64
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))


def creation_requests(plan):
    requests = []
    for row in plan['resource_changes']:
        if row.get('mode') != 'managed' or row['change']['actions'] != ['create']:
            continue
        value = row['change']['after']
        tags = value.get('tags_all') or value.get('tags') or {}
        kind = {'aws_key_pair': 'key-pair', 'aws_security_group': 'security-group',
                'aws_ebs_volume': 'volume'}.get(row['type'])
        if kind is None:
            continue
        if not tags.get('KitEnvironment') or tags.get('created-by-sandbox-kit') != 'true':
            raise ValueError('Creation preflight requires explicit environment ownership tags')
        payload = {'DryRun': True, 'TagSpecifications': [{'ResourceType': kind,
                   'Tags': [{'Key': k, 'Value': v} for k, v in sorted(tags.items())]}]}
        if kind == 'key-pair':
            operation = 'import-key-pair'
            payload.update(KeyName=value['key_name'], PublicKeyMaterial=base64.b64encode(value['public_key'].encode()).decode())
        elif kind == 'security-group':
            operation = 'create-security-group'
            payload.update(GroupName=value['name'], Description=value['description'], VpcId=value['vpc_id'])
        else:
            operation = 'create-volume'
            payload.update(AvailabilityZone=value['availability_zone'], Size=value['size'],
                           VolumeType=value['type'], Encrypted=value['encrypted'])
            for field, name in [('iops', 'Iops'), ('throughput', 'Throughput')]:
                if value.get(field) is not None: payload[name] = value[field]
        requests.append((row['address'], operation, payload))
    return requests


def check(plan, profile, region, run=subprocess.run):
    checked = []
    for address, operation, payload in creation_requests(plan):
        result = run(['aws', '--profile', profile, '--region', region, '--no-cli-pager',
                      '--cli-connect-timeout', '10', '--cli-read-timeout', '30', 'ec2', operation,
                      '--cli-input-json', json.dumps(payload)], capture_output=True, timeout=60)
        # Success is specifically the AWS DryRunOperation error, never exit zero.
        # Denied permissions, transport failures and invalid inputs must stop apply.
        if result.returncode == 0 or not re.search(rb'\(DryRunOperation\)', result.stderr):
            codes = re.findall(rb'\(([A-Za-z][A-Za-z0-9]+)\)', result.stderr)
            code = codes[0].decode() if codes else 'unexpected-response'
            raise RuntimeError('EC2 permission preflight failed for ' + operation + ': ' + code)
        checked.append({'address': address, 'operation': operation, 'authorized_dry_run': True})
    return {'checks': checked, 'resources_created': 0, 'run_instances_verified': False}


def read_selection_capacity(plan, profile, region, run=subprocess.run):
    """Read the selected AZ offerings and account vCPU quota before any create."""
    from kit_machines import capacity, instance_types
    instances = [row['change']['after'] for row in plan.get('resource_changes', [])
                 if row.get('mode') == 'managed' and row['type'] == 'aws_instance'
                 and row['change']['actions'] == ['create']]
    if len(instances) != 2:
        raise ValueError('Selection capacity check requires the two reviewed new instances')
    types = {row['instance_type'] for row in instances}
    zone = plan.get('variables', {}).get('foundation', {}).get('value', {}).get('availability_zone')
    if (len(types) != 2 or not isinstance(zone, str) or
            any(row.get('availability_zone') not in (None, zone) for row in instances)):
        raise ValueError('Selection capacity check requires two instance types in one AZ')

    def query(service, action, *args):
        result = run(['aws', '--profile', profile, '--region', region, '--no-cli-pager',
                      service, action, *args, '--output', 'json'], capture_output=True, timeout=60)
        if result.returncode:
            raise RuntimeError('Read-only capacity check failed: ' + service + ' ' + action)
        return json.loads(result.stdout)

    offered = query('ec2', 'describe-instance-type-offerings', '--location-type', 'availability-zone',
                    '--filters', 'Name=location,Values=' + zone,
                    'Name=instance-type,Values=' + ','.join(sorted(types)))
    available = {(row['Location'], row['InstanceType']) for row in offered['InstanceTypeOfferings']}
    if available != {(zone, kind) for kind in types}:
        raise ValueError('Selected EC2 instance types are not both offered in ' + zone)
    quota = query('service-quotas', 'get-service-quota', '--service-code', 'ec2',
                  '--quota-code', 'L-1216C47A')['Quota']['Value']
    # The EC2 limit applies to vCPU that is running now, not to what is declared. Count pending and
    # running instances, plus unused capacity reservations, which also consume the On-Demand quota.
    table = instance_types()

    def cpus(kind):
        if kind not in table:
            raise ValueError('Instance type missing from the vCPU table: ' + kind)
        return table[kind]['vcpu']

    live = query('ec2', 'describe-instances', '--filters',
                 'Name=instance-state-name,Values=pending,running')
    running = sum(cpus(row['InstanceType']) for reservation in live['Reservations']
                  for row in reservation['Instances'])
    reservations = query('ec2', 'describe-capacity-reservations', '--filters', 'Name=state,Values=active')
    reserved_unused = sum(cpus(row['InstanceType']) * row.get('AvailableInstanceCount', 0)
                          for row in reservations['CapacityReservations'])
    needed = sum(cpus(row['instance_type']) for row in instances)
    declared = capacity()['total_vcpu']
    if type(quota) not in (int, float) or running + reserved_unused + needed > quota:
        raise ValueError('Live Standard On-Demand vCPU quota cannot fit running, reserved and new instances')
    return {'availability_zone': zone, 'instance_types': sorted(types), 'quota_vcpu': quota,
            'running_vcpu': running, 'reserved_unused_vcpu': reserved_unused, 'new_vcpu': needed,
            'declared_total_vcpu': declared, 'resources_created': 0,
            'immediate_instance_capacity_verified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', required=True)
    parser.add_argument('--profile', required=True)
    parser.add_argument('--region', required=True)
    parser.add_argument('--selection-read-only', action='store_true')
    args = parser.parse_args()
    with open(args.plan) as stream: plan = json.load(stream)
    result = (read_selection_capacity(plan, args.profile, args.region) if args.selection_read_only
              else check(plan, args.profile, args.region))
    print(json.dumps(result))


if __name__ == '__main__':
    main()

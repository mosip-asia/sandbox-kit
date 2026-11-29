"""Reviewed full-reference capacity and retained-disk EC2 lifecycle.

Uses the existing SavedPlan command path and environment guard. Application/data
recovery is verified separately by the staged smoke checks after resume.
"""
import json
import sys
from pathlib import Path

from foundation_runner import machine_changes, verify_private_source
from reference_cluster import verify_inventory
from reference_runtime import SavedPlan, assert_plan, read_bound

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import dns_records, reference_identity, shared_identifiers

REF = reference_identity()


def validate_capacity(plan, addresses, disposal=False, reapply=False):
    rows = [r for r in plan['resource_changes'] if r.get('mode') == 'managed']
    if {r['address'] for r in rows} != set(addresses) or len(rows) != len(addresses):
        raise ValueError('Capacity owners differ from exact review')
    if disposal:
        return assert_plan(plan, addresses, True)
    expected = {'aws_instance': 11, 'aws_ebs_volume': 4, 'aws_volume_attachment': 4,
                'aws_key_pair': 1, 'aws_security_group': 1}
    if plan.get('errored') or plan.get('complete') is False:
        raise ValueError('Incomplete capacity plan')
    owned_dns = dns_records(REF['id'])
    if owned_dns:
        expected['aws_route53_record'] = len(owned_dns['names'])
    changes = machine_changes(plan, reapply, expected=expected)
    if owned_dns:
        records = [row['change']['after'] for row in changes if row['type'] == 'aws_route53_record']
        if ({(r['name'] or '').rstrip('.') for r in records} != owned_dns['names']
                or any(r['type'] != 'A' or r['zone_id'] != owned_dns['zone_id'] or r['ttl'] != 60 for r in records)):
            raise ValueError('DNS records differ from the environment\'s configured names, zone and TTL')


class CapacityPlan(SavedPlan):
    def verify(self):
        r = self.review
        if (r.get('approved') is not True or not r.get('authorization_id') or
                r.get('capacity_apply_allowed') is not True or r.get('capacity_lifecycle_authorized') is not None):
            raise ValueError('Explicit full capacity authorization required')
        if not r.get('bound_files'):
            raise ValueError('Source/input binding required')
        bound = {str(Path(row['path']).absolute()) for row in r['bound_files']}
        required = [p for folder in ('terraform/layers/machines', 'terraform/modules/foundation-hosts',
                    'terraform/modules/foundation-storage', 'terraform/modules/host-contract',
                    'terraform/modules/environment-contract') for p in (KIT / folder).glob('*.tf')]
        required += [KIT / 'upstream-lock.json', KIT / 'terraform/layers/machines/.terraform.lock.hcl',
                     KIT / 'scripts/operations/reference_capacity.py', KIT / 'scripts/operations/aws_capacity_preflight.py',
                     KIT / 'scripts/operations/reference_runtime.py', KIT / 'scripts/operations/destroy_guard.py',
                     KIT / 'scripts/operations/foundation_runner.py', KIT / 'scripts/operations/reference_stages.py',
                     KIT / '.github/workflows/sandbox-kit-reference-stages.yml']
        if not {str(p) for p in required}.issubset(bound):
            raise ValueError('Complete capacity source binding required')
        for row in r['bound_files']:
            read_bound(row['path'], row['sha256'], private=row['private'])
        read_bound(r['tfvars_path'], r['tfvars_sha256'])
        read_bound(r['plan_path'], r['plan_sha256'])
        plan = json.loads(read_bound(r['plan_json_path'], r['plan_json_sha256']))
        inputs = json.loads(read_bound(r['tfvars_path'], r['tfvars_sha256']))
        if any(plan.get('variables', {}).get(k, {}).get('value') != value for k, value in inputs.items()):
            raise ValueError('Plan variables differ from bound inputs')
        from reference_runtime import empty_disposal
        if not empty_disposal(r, plan):
            validate_capacity(plan, r['allowed_addresses'], r.get('disposal', False), r.get('reapply', False))


def aws(commands, phase, *args):
    return json.loads(commands.invoke(phase, ['aws', '--profile', REF['profile'], '--region', REF['region'],
                                             '--no-cli-pager', *args]) or b'{}')


def capacity_stage(action, review, commands):
    if action not in ('verify', 'deploy', 'reapply', 'cleanup'):
        raise ValueError('Unsupported capacity action')
    if bool(review.get('disposal')) != (action == 'cleanup') or bool(review.get('reapply')) != (action == 'reapply'):
        raise ValueError('Capacity review action mismatch')
    plan = CapacityPlan(commands, KIT / 'terraform/layers/machines', review)
    plan.verify_binary('capacity-preflight')
    config = json.loads(read_bound(review['tfvars_path'], review['tfvars_sha256']))
    access = aws(commands, 'access-read', 'ec2', 'describe-instances', '--filters',
                 'Name=tag:KitSharedBase,Values=' + shared_identifiers()['id'], 'Name=tag:KitRole,Values=wireguard',
                 'Name=instance-state-name,Values=running')
    verify_private_source(config, [i for r in access['Reservations'] for i in r['Instances']])
    if action in ('deploy', 'verify'):
        commands.invoke('capacity-permissions', [sys.executable, str(KIT / 'scripts/operations/aws_capacity_preflight.py'),
                        '--plan', review['plan_json_path'], '--profile', REF['profile'], '--region', REF['region']])
    if action != 'verify':
        plan.apply('capacity-' + action)
    if action in ('deploy', 'reapply'):
        raw = commands.invoke('capacity-inventory', ['terraform', '-chdir=' + str(plan.root),
                                                   'output', '-json', 'foundation_inventory'])
        verify_inventory(json.loads(raw))
        path = commands.work / 'foundation-inventory.json'
        path.write_bytes(raw); path.chmod(0o600)
    return {'action': action, 'capacity_applied': action != 'verify', 'runtime_accepted': False}


def lifecycle(action, review, commands):
    if action not in ('pause', 'resume') or review.get('approved') is not True or not review.get('authorization_id'):
        raise ValueError('Explicit lifecycle review required')
    if (review.get('action') != action or review.get('capacity_lifecycle_authorized') != action or
            review.get('capacity_apply_allowed') is not False):
        raise ValueError('Lifecycle scope mismatch')
    for row in review['bound_files']:
        read_bound(row['path'], row['sha256'], private=row['private'])
    inventory = review['inventory']
    hosts = verify_inventory(json.loads(read_bound(inventory['path'], inventory['sha256'])))
    ids = sorted(h['id'] for h in hosts.values())
    response = aws(commands, 'lifecycle-read', 'ec2', 'describe-instances', '--filters',
                   'Name=tag:KitEnvironment,Values=' + REF['id'], 'Name=instance-state-name,Values=pending,running,stopping,stopped')
    found = [i for r in response['Reservations'] for i in r['Instances']]
    if sorted(i['InstanceId'] for i in found) != ids:
        raise ValueError('Live workload inventory differs from review')
    disks = {}
    from profile_capacity import LIFECYCLE_STATES
    accepted = LIFECYCLE_STATES[action]
    states = {instance['InstanceId']: instance['State']['Name'] for instance in found}
    for instance in found:
        tags = {t['Key']: t['Value'] for t in instance.get('Tags', [])}
        if any(tags.get(k) != v for k, v in {'created-by-sandbox-kit': 'true',
                'sandbox-kit-environment': REF['label']}.items()) or instance['State']['Name'] not in accepted:
            raise ValueError('Lifecycle ownership/state mismatch')
        host = next(h for h in hosts.values() if h['id'] == instance['InstanceId'])
        if instance['PrivateIpAddress'] != host['private_ip'] or instance.get('PublicIpAddress'):
            raise ValueError('Lifecycle private address changed')
        disks[instance['InstanceId']] = sorted(b['Ebs']['VolumeId'] for b in instance['BlockDeviceMappings'])
    if disks != review['retained_volumes']:
        raise ValueError('Retained disk identities differ from review')
    # Resume support services first. No disk detach, delete or Terraform apply.
    groups = [ids] if action == 'pause' else [sorted(h['id'] for n,h in hosts.items() if '-support-' in n),
                                             sorted(h['id'] for n,h in hosts.items() if '-support-' not in n)]
    for index, group in enumerate(groups):
        operation = 'stop' if action == 'pause' else 'start'
        remaining = [i for i in group if states[i] == accepted[0]]
        if remaining:
            aws(commands, f'lifecycle-{index}', 'ec2', operation + '-instances', '--instance-ids', *remaining)
        commands.invoke(f'lifecycle-wait-{index}', ['aws', '--profile', REF['profile'], '--region', REF['region'],
                        'ec2', 'wait', 'instance-stopped' if action == 'pause' else 'instance-running', '--instance-ids', *group])
    return {'action': action, 'retained_volumes': disks, 'data_recovery_accepted': False,
            'runtime_accepted': False}

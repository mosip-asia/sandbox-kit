"""Saved-plan owner and security checks for one selection-profile capacity rung."""
import json
from pathlib import Path
import re
import sys

from reference_runtime import SavedPlan, assert_plan, read_bound

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import aws_profile, dns_records, load as load_config, operation_scope, shared_identifiers
from kit_machines import environment_vms


def machine_changes(plan, reapply, expected, environment):
    changes = [row for row in plan.get('resource_changes', []) if row.get('mode') == 'managed']
    actual = {kind: sum(row['type'] == kind for row in changes) for kind in {row['type'] for row in changes}}
    allowed = [['no-op']] if reapply else [['create']]
    # A reapply may add the environment's DNS records to machines that already exist; nothing else may be created.
    allowed_for = lambda row: allowed + ([['create']] if reapply and row['type'] == 'aws_route53_record' else [])
    if actual != expected or any(row['change']['actions'] not in allowed_for(row) for row in changes):
        raise ValueError('Selection machine plan contains an unexpected owner or action')
    tags = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': environment + '-sandbox-kit',
            'KitEnvironment': environment}
    for row in changes:
        after = row['change']['after']
        if row['type'] not in ('aws_volume_attachment', 'aws_route53_record'):
            actual_tags = after.get('tags_all', after.get('tags', {})) or {}
            if any(actual_tags.get(key) != value for key, value in tags.items()):
                raise ValueError('Selection resource lacks registered owner tags')
        if row['type'] == 'aws_instance':
            if (any((after.get('volume_tags') or {}).get(key) != value for key, value in tags.items()) or
                    after['ami'] != load_config()['compute']['ami_id'] or after['associate_public_ip_address'] is not False or
                    after['root_block_device'][0]['encrypted'] is not True or
                    after['metadata_options'][0]['http_tokens'] != 'required'):
                raise ValueError('Selection instance has unexpected launch security settings')
    return changes


def validate_capacity(plan, addresses, environment_id, disposal=False, reapply=False):
    scope = operation_scope(environment_id)
    if scope['profile'] == 'rdi-reference':
        raise ValueError('Use reference capacity for rdi-reference')
    rows = [row for row in plan.get('resource_changes', []) if row.get('mode') == 'managed']
    if {row['address'] for row in rows} != set(addresses) or len(rows) != len(addresses):
        raise ValueError('Capacity owners differ from the exact selection review')
    if disposal:
        return assert_plan(plan, addresses, True, environment_id)
    if plan.get('errored') or plan.get('complete') is False:
        raise ValueError('Incomplete selection capacity plan')
    groups = environment_vms(scope['profile'], scope['size'])
    if set(groups) != {'main-control', 'main-support'}:
        raise ValueError('Unsupported selection machine layout')
    disks = sum(len(group['data_disks']) * group['count'] for group in groups.values())
    instances = sum(group['count'] for group in groups.values())
    expected = {'aws_instance': instances, 'aws_ebs_volume': disks,
                'aws_volume_attachment': disks, 'aws_key_pair': 1, 'aws_security_group': 1}
    owned_dns = dns_records(environment_id)
    if owned_dns:
        expected['aws_route53_record'] = len(owned_dns['names'])
    changes = machine_changes(plan, reapply, expected=expected, environment=environment_id)
    if owned_dns:
        records = [row['change']['after'] for row in changes if row['type'] == 'aws_route53_record']
        if ({(r['name'] or '').rstrip('.') for r in records} != owned_dns['names']
                or any(r['type'] != 'A' or r['zone_id'] != owned_dns['zone_id'] or r['ttl'] != 60 for r in records)):
            raise ValueError('DNS records differ from the environment\'s configured names, zone and TTL')
    hosts = {environment_id + '-' + group + '-1': row for group, row in groups.items()}
    expected_disks = {host + '/' + disk: spec for host, row in hosts.items() for disk, spec in row['data_disks'].items()}
    seen_hosts, seen_disks = set(), set()
    for change in changes:
        address, after = change['address'], change['change']['after']
        if change['type'] == 'aws_instance':
            match = re.search(r'\.aws_instance\.host\["([^"]+)"\]$', address)
            if not match or match.group(1) not in hosts or match.group(1) in seen_hosts:
                raise ValueError('Selection instance address differs from registered hosts')
            name = match.group(1)
            spec = hosts[name]
            root = after['root_block_device'][0]
            if (after['instance_type'] != spec['instance_type'] or after['tags']['Name'] != name or
                    root['volume_size'] != spec['root_disk_gib'] or root['volume_type'] != 'gp3' or
                    root['delete_on_termination'] is not True):
                raise ValueError('Selection instance shape differs from registered hosts')
            seen_hosts.add(name)
        elif change['type'] == 'aws_ebs_volume':
            match = re.search(r'\.aws_ebs_volume\.data\["([^"]+)"\]$', address)
            if not match or match.group(1) not in expected_disks or match.group(1) in seen_disks:
                raise ValueError('Selection data disk address differs from registered hosts')
            name = match.group(1)
            spec = expected_disks[name]
            if (after['size'] != spec['size_gib'] or after['type'] != spec['type'] or after['encrypted'] is not True or
                    after['tags']['KitHost'] != name.split('/')[0] or after['tags']['KitDataRole'] != name.split('/')[1]):
                raise ValueError('Selection data disk shape differs from registered hosts')
            seen_disks.add(name)
    if seen_hosts != set(hosts) or seen_disks != set(expected_disks):
        raise ValueError('Selection plan omits a registered host or data disk')
    return changes


KIT = Path(__file__).resolve().parents[2]


class CapacityPlan(SavedPlan):
    """Use the existing binary-plan apply path with the selected owner inventory."""
    def verify(self):
        review = self.review
        environment = self.commands.environment
        root = self.root.absolute()
        if any(path.is_symlink() for path in (root, *root.parents)) or not root.is_dir():
            raise ValueError('Canonical existing Terraform root required')
        if operation_scope(environment)['profile'] == 'rdi-reference':
            raise ValueError('Reference capacity uses its existing reviewed runner')
        if (review.get('approved') is not True or not review.get('authorization_id') or
                review.get('capacity_apply_allowed') is not True or
                review.get('capacity_lifecycle_authorized') is not None):
            raise ValueError('Explicit selection capacity authorization required')
        required = [p for folder in ('terraform/layers/machines', 'terraform/modules/foundation-hosts',
                    'terraform/modules/foundation-storage', 'terraform/modules/host-contract',
                    'terraform/modules/environment-contract', 'terraform/modules/kit-environments', 'terraform/modules/public-entry')
                    for p in (KIT / folder).glob('*.tf')]
        required += [KIT / name for name in ('upstream-lock.json',
                    'terraform/layers/machines/.terraform.lock.hcl',
                    'scripts/operations/profile_capacity.py', 'scripts/operations/profile_cluster.py',
                    'scripts/operations/aws_capacity_preflight.py', 'scripts/operations/reference_runtime.py',
                    'scripts/operations/reference_stages.py', 'scripts/operations/foundation_runner.py',
                    'scripts/operations/destroy_guard.py', 'sandbox-kit.config.json',
                    'scripts/implementation/kit_environments.py', 'scripts/implementation/kit_machines.py',
                    'scripts/implementation/profile_sizes.py', 'scripts/implementation/profile_selection.py',
                    'terraform/profiles/instance-types.json', 'terraform/profiles/profiles.json',
                    '.github/workflows/sandbox-kit-reference-stages.yml')]
        required += list((KIT / 'terraform/profiles/hackathon').glob('*.json'))
        bound = {str(Path(row['path']).absolute()) for row in review.get('bound_files', [])}
        if not {str(path) for path in required}.issubset(bound):
            raise ValueError('Complete selection capacity source binding required')
        for row in review['bound_files']:
            read_bound(row['path'], row['sha256'], private=row['private'])
        inputs = json.loads(read_bound(review['tfvars_path'], review['tfvars_sha256']))
        read_bound(review['plan_path'], review['plan_sha256'])
        plan = json.loads(read_bound(review['plan_json_path'], review['plan_json_sha256']))
        if inputs.get('configuration', {}).get('environment_id') != environment:
            raise ValueError('Capacity inputs differ from the registered environment')
        if any(plan.get('variables', {}).get(key, {}).get('value') != value for key, value in inputs.items()):
            raise ValueError('Plan variables differ from bound inputs')
        from reference_runtime import empty_disposal
        if not empty_disposal(review, plan):
            validate_capacity(plan, review['allowed_addresses'], environment,
                              review.get('disposal', False), review.get('reapply', False))


def capacity_stage(action, review, commands):
    """Apply one reviewed selection plan, then retain its exact host inventory."""
    if action == 'cleanup':
        raise ValueError('Selection capacity cleanup requires the reviewed environment destroy action')
    if action not in ('verify', 'deploy', 'reapply') or bool(review.get('reapply')) != (action == 'reapply') or review.get('disposal'):
        raise ValueError('Unsupported selection capacity action')
    plan = CapacityPlan(commands, KIT / 'terraform/layers/machines', review)
    plan.verify_binary('capacity-preflight')
    from reference_capacity import aws
    from foundation_runner import verify_private_source
    config = json.loads(read_bound(review['tfvars_path'], review['tfvars_sha256']))
    access = aws(commands, 'access-read', 'ec2', 'describe-instances', '--filters',
                 'Name=tag:KitSharedBase,Values=' + shared_identifiers()['id'], 'Name=tag:KitRole,Values=wireguard',
                 'Name=instance-state-name,Values=running')
    verify_private_source(config, [instance for reservation in access['Reservations'] for instance in reservation['Instances']])
    if action in ('verify', 'deploy'):
        commands.invoke('capacity-availability', [sys.executable, str(KIT / 'scripts/operations/aws_capacity_preflight.py'),
                        '--plan', review['plan_json_path'], '--profile', aws_profile(),
                        '--region', operation_scope(commands.environment)['region'], '--selection-read-only'])
        commands.invoke('capacity-permissions', [sys.executable, str(KIT / 'scripts/operations/aws_capacity_preflight.py'),
                        '--plan', review['plan_json_path'], '--profile', aws_profile(), '--region', operation_scope(commands.environment)['region']])
    if action != 'verify':
        plan.apply('capacity-' + action)
    if action in ('deploy', 'reapply'):
        raw = commands.invoke('capacity-inventory', ['terraform', '-chdir=' + str(plan.root),
                                                   'output', '-json', 'foundation_inventory'])
        from profile_cluster import verify_inventory
        verify_inventory(json.loads(raw), commands.environment)
        output = commands.work / 'foundation-inventory.json'
        output.write_bytes(raw)
        output.chmod(0o600)
    return {'action': action, 'capacity_applied': action != 'verify', 'runtime_accepted': False}


class CapacityDisposalPlan(CapacityPlan):
    """Dispose of the machines layer alone, for an environment whose cluster layers hold nothing.

    The ordered three-layer teardown needs a live cluster inspection contract. With no cluster there is nothing to
    inspect, so this path instead requires the platform and MOSIP states to hold no managed resource, applies only
    the reviewed machines disposal plan after the same disposal policy checks, and audits survivors afterwards."""
    def apply(self, phase):
        self.verify_binary(phase)
        from destroy_guard import validate_disposal_policy
        validate_disposal_policy(self)
        return self.commands.invoke(phase, ['terraform', '-chdir=' + str(self.root), 'apply', '-input=false', '-no-color',
                                            self.review['plan_path']], timeout=self.review.get('apply_timeout_seconds', 1200))


def disposal_plan_class(reference):
    """The reviewed plan class for a capacity-only disposal.

    The reference profile is disposed of with the reference capacity plan class, whose binding and disposal checks
    (exact owners, the environment's own tags and DNS records) are the ones it was deployed with; the selection
    profile keeps its own. The apply and every policy check around it are the same for both."""
    if not reference:
        return CapacityDisposalPlan
    from reference_capacity import CapacityPlan as ReferenceCapacityPlan
    return type('ReferenceCapacityDisposalPlan', (ReferenceCapacityPlan,), {'apply': CapacityDisposalPlan.apply})


def capacity_disposal(review, commands):
    """Apply one reviewed machines disposal plan, then release the in-cluster state that left with the machines."""
    reference = operation_scope(commands.environment)['profile'] == 'rdi-reference'
    if (review.get('disposal') is not True or
            review.get('capacity_only') is not True or review.get('approved') is not True or
            not review.get('authorization_id') or review.get('capacity_apply_allowed') is not True):
        raise ValueError('An approved capacity-only disposal review is required')
    from destroy_guard import IN_CLUSTER, layer_addresses, managed_state_entries, resource_type, survivor_audit
    from reference_runtime import next_read_phase
    # In-cluster resources (Helm releases, Kubernetes objects) cannot outlive the machines they run on, so they leave
    # with them: their state entries are released after the machines are gone. Anything the upper layers own outside
    # the cluster (an AWS resource, say) is never released this way and stops the disposal.
    held = {}
    for name in ('mosip', 'platform'):
        managed, _ = managed_state_entries(layer_addresses(commands, KIT / 'terraform/layers' / name, next_read_phase(commands, 'upper-' + name), 600))
        if any(not IN_CLUSTER.fullmatch(resource_type(address)) for address in managed):
            raise ValueError('The ' + name + ' layer owns something outside the cluster; use the ordered environment teardown')
        held[name] = managed
    plan = disposal_plan_class(reference)(commands, KIT / 'terraform/layers/machines', review)
    plan.apply('capacity-destroy')
    for name, addresses in held.items():
        if addresses:
            commands.invoke('release-' + name + '-state', ['terraform', '-chdir=' + str(KIT / 'terraform/layers' / name),
                                                           'state', 'rm', *addresses], timeout=1800)
    audit = survivor_audit(commands, {'capacity': plan.root, 'platform': KIT / 'terraform/layers/platform',
                                      'mosip': KIT / 'terraform/layers/mosip'})
    if audit.get('complete') is not True:
        raise ValueError('The survivor audit found owned survivors or could not complete')
    return {'action': 'destroy', 'capacity_applied': False, 'capacity_disposed': True,
            'survivors': audit, 'runtime_accepted': False}


# The states a host may be in when the action starts: where it comes from, on the way, or already there (an interrupted run is completed by running it again).
LIFECYCLE_STATES = {'pause': ('running', 'stopping', 'stopped'), 'resume': ('stopped', 'pending', 'running')}


def lifecycle(action, review, commands):
    """Stop or resume only the reviewed two hosts; retain every attached disk."""
    if action not in ('pause', 'resume') or review.get('approved') is not True or not review.get('authorization_id'):
        raise ValueError('Explicit selection lifecycle review required')
    if (review.get('action') != action or review.get('capacity_lifecycle_authorized') != action or
            review.get('capacity_apply_allowed') is not False):
        raise ValueError('Selection lifecycle scope mismatch')
    for row in review['bound_files']:
        read_bound(row['path'], row['sha256'], private=row['private'])
    from profile_cluster import verify_inventory
    inventory = review['inventory']
    hosts = verify_inventory(json.loads(read_bound(inventory['path'], inventory['sha256'])), commands.environment)
    ids = sorted(host['id'] for host in hosts.values())
    from reference_capacity import aws
    response = aws(commands, 'lifecycle-read', 'ec2', 'describe-instances', '--filters',
                   'Name=tag:KitEnvironment,Values=' + commands.environment,
                   'Name=instance-state-name,Values=pending,running,stopping,stopped')
    found = [instance for reservation in response['Reservations'] for instance in reservation['Instances']]
    if sorted(instance['InstanceId'] for instance in found) != ids:
        raise ValueError('Live selection hosts differ from the reviewed inventory')
    disks = {}
    accepted = LIFECYCLE_STATES[action]
    states = {instance['InstanceId']: instance['State']['Name'] for instance in found}
    for instance in found:
        tags = {row['Key']: row['Value'] for row in instance.get('Tags', [])}
        if any(tags.get(key) != value for key, value in {
                'created-by-sandbox-kit': 'true',
                'sandbox-kit-environment': commands.environment + '-sandbox-kit',
                'KitEnvironment': commands.environment}.items()) or instance['State']['Name'] not in accepted:
            raise ValueError('Selection lifecycle ownership or state differs from review')
        host = next(host for host in hosts.values() if host['id'] == instance['InstanceId'])
        if instance['PrivateIpAddress'] != host['private_ip'] or instance.get('PublicIpAddress'):
            raise ValueError('Selection host private address changed')
        disks[instance['InstanceId']] = sorted(block['Ebs']['VolumeId'] for block in instance['BlockDeviceMappings'])
    if disks != review['retained_volumes']:
        raise ValueError('Selection retained disks differ from review')
    groups = [ids] if action == 'pause' else [
        [hosts[commands.environment + '-main-support-1']['id']],
        [hosts[commands.environment + '-main-control-1']['id']]]
    for index, group in enumerate(groups):
        operation = 'stop' if action == 'pause' else 'start'
        remaining = [i for i in group if states[i] == accepted[0]]
        if remaining:
            aws(commands, 'lifecycle-' + str(index), 'ec2', operation + '-instances', '--instance-ids', *remaining)
        commands.invoke('lifecycle-wait-' + str(index), [
            'aws', '--profile', aws_profile(), '--region', operation_scope(commands.environment)['region'],
            'ec2', 'wait', 'instance-stopped' if action == 'pause' else 'instance-running', '--instance-ids', *group])
    after = aws(commands, 'lifecycle-confirm', 'ec2', 'describe-instances', '--filters',
                'Name=tag:KitEnvironment,Values=' + commands.environment,
                'Name=instance-state-name,Values=' + ('stopped' if action == 'pause' else 'running'))
    confirmed = [instance for reservation in after['Reservations'] for instance in reservation['Instances']]
    if sorted(instance['InstanceId'] for instance in confirmed) != ids:
        raise ValueError('Selection lifecycle host set changed after the operation')
    confirmed_disks = {}
    confirmed_state = 'stopped' if action == 'pause' else 'running'
    for instance in confirmed:
        tags = {row['Key']: row['Value'] for row in instance.get('Tags', [])}
        if (any(tags.get(key) != value for key, value in {
                'created-by-sandbox-kit': 'true',
                'sandbox-kit-environment': commands.environment + '-sandbox-kit',
                'KitEnvironment': commands.environment}.items()) or
                instance['State']['Name'] != confirmed_state):
            raise ValueError('Selection lifecycle marker or final instance state changed')
        confirmed_disks[instance['InstanceId']] = sorted(
            block['Ebs']['VolumeId'] for block in instance['BlockDeviceMappings'])
    if confirmed_disks != disks:
        raise ValueError('Selection volume IDs changed during the lifecycle operation')
    return {'action': action, 'retained_volumes': confirmed_disks,
            'cost_state': ('EC2 compute stopped; EBS storage remains allocated' if action == 'pause'
                           else 'EC2 compute running; EBS storage remains allocated'),
            'data_recovery_accepted': False,
            'runtime_accepted': False}

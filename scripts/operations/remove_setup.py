#!/usr/bin/env python3
"""Administrator-only: remove the one-time AWS setup, after every deployment has been destroyed.

Run it from your own computer with an AWS administrator profile. It cannot run in a workflow: the workflows use the roles,
state, stores and VPN that it removes. Without --apply it only lists what it would do. With --apply it asks for the account
ID, then deletes PERMANENTLY, including every record and credential in the protected stores. It is safe to run again.

Everything is found by the exact names and tags that the setup creates for this config. Local Terraform state files are not
needed. A read that fails stops the run; it is never treated as 'not there'.

Exit 0: nothing blocks the removal (listing), or the removal passed. Exit 2: blocked, nothing changed. Exit 1: error or failure."""
import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import guard_check
import kit_environments

PUBLIC_ENTRY_POLICY = 'sandboxkit-public-entry-'               # one per environment that selects public access
LEGACY_PUBLIC_ENTRY_POLICY = 'sandboxkit-reference-public-entry'   # the single policy of a setup applied before 16 December 2026
VPN_DOCUMENT = 'SandboxKit-VpnPeers'
OIDC_HOST = 'token.actions.githubusercontent.com'
KMS_PENDING_DAYS = 7
LIVE_STATES = 'pending,running,shutting-down,stopping,stopped'


class Failure(Exception):
    pass


def command(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=900)
    if result.returncode != 0:
        lines = [line.strip() for line in result.stderr.splitlines() if line.strip()]
        raise Failure('%s: %s' % (' '.join(args[:3]) if args[0] == 'gh' else ' '.join(args[5:7]), lines[-1] if lines else 'failed'))
    return result.stdout


class Aws:
    def __init__(self, profile, region, run=command):
        self.base, self.run = ['aws', '--profile', profile, '--region', region], run

    def __call__(self, *args):
        output = self.run(self.base + list(args) + ['--output', 'json'])
        return json.loads(output) if output.strip() else {}


def tags(resource):
    return {tag['Key']: tag['Value'] for tag in resource.get('Tags') or []}


def names(config):
    account, base = config['aws']['account_id'], config['shared_base']['id']
    environments = sorted(config['environments'])
    return {
        'account': account, 'base': base, 'environments': environments,
        'state_bucket': config['aws']['state_bucket'],
        'stores': {env: kit_environments.chain_store_bucket_name(env, config) for env in environments},
        'roles': ['sandboxkit-actions-env-' + env for env in environments] +
                 ['sandboxkit-actions-shared-' + base, 'sandboxkit-%s-access-host' % base],
        'instance_profile': 'sandboxkit-%s-access-host' % base,
        'key_descriptions': {'Protected chain store for ' + env for env in environments},
        'oidc': 'arn:aws:iam::%s:oidc-provider/%s' % (account, OIDC_HOST),
        'policies': ['arn:aws:iam::%s:policy/%s' % (account, name) for name in
                     [PUBLIC_ENTRY_POLICY + env for env in environments] + [LEGACY_PUBLIC_ENTRY_POLICY]],
    }


def discover(aws, config):
    """What the setup has left in the account. Read-only."""
    n = names(config)
    found = {}
    buckets = [row['Name'] for row in aws('s3api', 'list-buckets').get('Buckets', [])]
    found['stores'] = [bucket for bucket in n['stores'].values() if bucket in buckets]
    found['state_bucket'] = [n['state_bucket']] if n['state_bucket'] in buckets else []

    roles = aws('iam', 'list-roles').get('Roles', [])
    found['roles'] = [row['RoleName'] for row in roles if row['RoleName'] in n['roles']]
    found['instance_profile'] = [row['InstanceProfileName'] for row in aws('iam', 'list-instance-profiles').get('InstanceProfiles', [])
                                 if row['InstanceProfileName'] == n['instance_profile']]
    found['policy'] = [row['Arn'] for row in aws('iam', 'list-policies', '--scope', 'Local').get('Policies', []) if row['Arn'] in n['policies']]
    providers = [row['Arn'] for row in aws('iam', 'list-open-id-connect-providers').get('OpenIDConnectProviderList', [])]
    found['oidc'] = [n['oidc']] if n['oidc'] in providers else []
    found['oidc_other_users'] = sorted(row['RoleName'] for row in roles if row['RoleName'] not in n['roles']
                                       and OIDC_HOST in json.dumps(row.get('AssumeRolePolicyDocument', {})))

    found['keys'], found['keys_pending'] = [], []
    for row in aws('kms', 'list-keys').get('Keys', []):
        key = aws('kms', 'describe-key', '--key-id', row['KeyId'])['KeyMetadata']
        if key.get('KeyManager') == 'CUSTOMER' and key.get('Description') in n['key_descriptions']:
            found['keys_pending' if key['KeyState'] == 'PendingDeletion' else 'keys'].append(key['KeyId'])

    documents = aws('ssm', 'list-documents', '--filters', 'Key=Owner,Values=Self').get('DocumentIdentifiers', [])
    found['document'] = [row['Name'] for row in documents if row['Name'] == VPN_DOCUMENT]

    in_base = 'Name=tag:KitSharedBase,Values=' + n['base']
    found['vpcs'] = [row['VpcId'] for row in aws('ec2', 'describe-vpcs', '--filters', in_base).get('Vpcs', [])]
    found['addresses'] = [row['AllocationId'] for row in aws('ec2', 'describe-addresses', '--filters', in_base).get('Addresses', [])]
    found['gateways'], found['nats'] = [], []
    for vpc in found['vpcs']:
        for instance in instances(aws, 'Name=vpc-id,Values=' + vpc):
            if tags(instance).get('KitSharedBase') == n['base'] and tags(instance).get('KitRole') == 'wireguard':
                found['gateways'].append(instance['InstanceId'])
        nats = aws('ec2', 'describe-nat-gateways', '--filter', 'Name=vpc-id,Values=' + vpc).get('NatGateways', [])
        found['nats'] += [row['NatGatewayId'] for row in nats if row['State'] != 'deleted']

    # Anything that looks like the setup's but is not in this config would survive the run, so it is reported.
    expected = set(n['stores'].values()) | set(n['roles'])
    found['unlisted'] = sorted(
        [bucket for bucket in buckets if bucket.startswith('sbk-chain-') and bucket.endswith('-%s-%s' % (n['account'], config['aws']['region'])) and bucket not in expected] +
        [row['RoleName'] for row in roles if row['RoleName'].startswith('sandboxkit-actions-') and row['RoleName'] not in expected])
    return found


def instances(aws, *filters):
    result = aws('ec2', 'describe-instances', '--filters', 'Name=instance-state-name,Values=' + LIVE_STATES, *filters)
    return [instance for reservation in result.get('Reservations', []) for instance in reservation['Instances']]


def lock_prefixes(n):
    layers = ['environments/%s/%s/terraform.tfstate.tflock' % (env, layer) for env in n['environments'] for layer in guard_check.LAYERS]
    return ['guards/', 'shared/%s/base/terraform.tfstate.tflock' % n['base']] + layers


def blockers(aws, config, found, run=command):
    """Reasons not to remove anything: a deployment, an operation or an unknown resource still uses the setup."""
    n, problems = names(config), []
    for env in n['environments']:
        left = [row['InstanceId'] for row in instances(aws, 'Name=tag:KitEnvironment,Values=' + env)]
        volumes = aws('ec2', 'describe-volumes', '--filters', 'Name=tag:KitEnvironment,Values=' + env).get('Volumes', [])
        if left or volumes:
            problems.append('%s is still deployed (%d instances, %d volumes). Run destroy first.' % (env, len(left), len(volumes)))
    for vpc in found['vpcs']:
        others = [row['InstanceId'] for row in instances(aws, 'Name=vpc-id,Values=' + vpc) if row['InstanceId'] not in found['gateways']]
        if others:
            problems.append('%s has instances other than the gateway: %s' % (vpc, ', '.join(others)))
        balancers = [row['LoadBalancerName'] for row in aws('elbv2', 'describe-load-balancers').get('LoadBalancers', []) if row.get('VpcId') == vpc]
        if balancers:
            problems.append('%s still has load balancers: %s' % (vpc, ', '.join(balancers)))
    zone = config.get('dns', {}).get('hosted_zone_id')
    if zone:
        records = aws('route53', 'list-resource-record-sets', '--hosted-zone-id', zone).get('ResourceRecordSets', [])
        for env in n['environments']:
            domain = env + '.' + config['environments'][env].get('dns_suffix', config['dns']['dns_suffix'])
            left = [row['Name'] for row in records if row['Name'].rstrip('.') == domain or row['Name'].rstrip('.').endswith('.' + domain)]
            if left:
                problems.append('%s still has %d DNS records under %s' % (env, len(left), domain))
    for bucket in found['state_bucket']:
        # The bucket also holds thousands of run records, so only the places a lock can be are listed.
        locks = []
        for prefix in lock_prefixes(n):
            rows = aws('s3api', 'list-objects-v2', '--bucket', bucket, '--prefix', prefix).get('Contents', [])
            locks += [row['Key'] for row in rows]
        if locks:
            problems.append('An operation holds a guard or state lock: ' + ', '.join(locks))
    repository = config['github']['repository']
    runs = json.loads(run(['gh', 'run', 'list', '-R', repository, '--limit', '100', '--json', 'status,databaseId']))
    active = [str(row['databaseId']) for row in runs if row['status'] != 'completed']
    if active:
        problems.append('Workflow runs are active or queued in %s: %s' % (repository, ', '.join(active)))
    if found['unlisted']:
        problems.append('Setup resources that this config does not name (use the config that created them): ' + ', '.join(found['unlisted']))
    return problems


def retry(action, attempts=18, pause=10, sleep=time.sleep):
    """AWS releases network and identity dependencies with a delay."""
    for attempt in range(attempts):
        try:
            return action()
        except Failure as error:
            if attempt == attempts - 1 or not any(code in str(error) for code in ('DependencyViolation', 'AuthFailure', 'InUse', 'DeleteConflict')):
                raise
            sleep(pause)


def empty_bucket(aws, bucket, say=print):
    deleted = 0
    for upload in aws('s3api', 'list-multipart-uploads', '--bucket', bucket).get('Uploads', []):
        aws('s3api', 'abort-multipart-upload', '--bucket', bucket, '--key', upload['Key'], '--upload-id', upload['UploadId'])
    while True:
        page = aws('s3api', 'list-object-versions', '--bucket', bucket, '--max-items', '1000')
        objects = [{'Key': row['Key'], 'VersionId': row['VersionId']} for kind in ('Versions', 'DeleteMarkers') for row in page.get(kind) or []]
        if not objects:
            return
        for start in range(0, len(objects), 1000):
            with tempfile.NamedTemporaryFile('w', suffix='.json') as request:
                json.dump({'Objects': objects[start:start + 1000], 'Quiet': True}, request)
                request.flush()
                errors = aws('s3api', 'delete-objects', '--bucket', bucket, '--delete', 'file://' + request.name).get('Errors')
            if errors:
                raise Failure('%d objects could not be deleted from %s: %s' % (len(errors), bucket, errors[0].get('Code')))
        deleted += len(objects)
        say('               ... %d object versions deleted from %s' % (deleted, bucket))


def remove_bucket(aws, bucket, say=print):
    # The protected stores deny deletion through their bucket policy, so the policy goes first.
    aws('s3api', 'delete-bucket-policy', '--bucket', bucket)
    empty_bucket(aws, bucket, say)
    aws('s3api', 'delete-bucket', '--bucket', bucket)


def remove_role(aws, role):
    for policy in aws('iam', 'list-role-policies', '--role-name', role).get('PolicyNames', []):
        aws('iam', 'delete-role-policy', '--role-name', role, '--policy-name', policy)
    for policy in aws('iam', 'list-attached-role-policies', '--role-name', role).get('AttachedPolicies', []):
        aws('iam', 'detach-role-policy', '--role-name', role, '--policy-arn', policy['PolicyArn'])
    for profile in aws('iam', 'list-instance-profiles-for-role', '--role-name', role).get('InstanceProfiles', []):
        aws('iam', 'remove-role-from-instance-profile', '--instance-profile-name', profile['InstanceProfileName'], '--role-name', role)
    retry(lambda: aws('iam', 'delete-role', '--role-name', role))


def remove_policy(aws, arn):
    for version in aws('iam', 'list-policy-versions', '--policy-arn', arn).get('Versions', []):
        if not version['IsDefaultVersion']:
            aws('iam', 'delete-policy-version', '--policy-arn', arn, '--version-id', version['VersionId'])
    retry(lambda: aws('iam', 'delete-policy', '--policy-arn', arn))


def remove_gateway(aws, instance):
    aws('ec2', 'terminate-instances', '--instance-ids', instance)
    aws('ec2', 'wait', 'instance-terminated', '--instance-ids', instance)


def remove_nat(aws, nat):
    aws('ec2', 'delete-nat-gateway', '--nat-gateway-id', nat)
    aws('ec2', 'wait', 'nat-gateway-deleted', '--nat-gateway-ids', nat)


def remove_vpc(aws, vpc):
    in_vpc = 'Name=vpc-id,Values=' + vpc
    for group in aws('ec2', 'describe-security-groups', '--filters', in_vpc).get('SecurityGroups', []):
        if group['GroupName'] != 'default':
            retry(lambda: aws('ec2', 'delete-security-group', '--group-id', group['GroupId']))
    for table in aws('ec2', 'describe-route-tables', '--filters', in_vpc).get('RouteTables', []):
        if any(link.get('Main') for link in table.get('Associations', [])):
            continue
        for link in table.get('Associations', []):
            aws('ec2', 'disassociate-route-table', '--association-id', link['RouteTableAssociationId'])
        aws('ec2', 'delete-route-table', '--route-table-id', table['RouteTableId'])
    for subnet in aws('ec2', 'describe-subnets', '--filters', in_vpc).get('Subnets', []):
        retry(lambda: aws('ec2', 'delete-subnet', '--subnet-id', subnet['SubnetId']))
    for gateway in aws('ec2', 'describe-internet-gateways', '--filters', 'Name=attachment.vpc-id,Values=' + vpc).get('InternetGateways', []):
        retry(lambda: aws('ec2', 'detach-internet-gateway', '--internet-gateway-id', gateway['InternetGatewayId'], '--vpc-id', vpc))
        aws('ec2', 'delete-internet-gateway', '--internet-gateway-id', gateway['InternetGatewayId'])
    retry(lambda: aws('ec2', 'delete-vpc', '--vpc-id', vpc))


def steps(aws, found, say=print):
    """(label, action, result word) in dependency order. The state bucket is last: it records what the rest was."""
    rows = []
    def add(label, items, action, result='REMOVED'):
        rows.extend(('%s %s' % (label, item), (lambda item=item: action(item)), result) for item in items)
    add('VPN gateway instance', found['gateways'], lambda i: remove_gateway(aws, i))
    add('NAT gateway', found['nats'], lambda i: remove_nat(aws, i))
    add('Elastic IP', found['addresses'], lambda i: retry(lambda: aws('ec2', 'release-address', '--allocation-id', i)))
    add('Shared network', found['vpcs'], lambda i: remove_vpc(aws, i))
    add('VPN peer command document', found['document'], lambda i: aws('ssm', 'delete-document', '--name', i))
    add('Protected store', found['stores'], lambda i: remove_bucket(aws, i, say))
    add('Store encryption key', found['keys'],
        lambda i: aws('kms', 'schedule-key-deletion', '--key-id', i, '--pending-window-in-days', str(KMS_PENDING_DAYS)), 'SCHEDULED')
    add('Instance profile', found['instance_profile'], lambda i: remove_profile(aws, i))
    add('IAM role', found['roles'], lambda i: remove_role(aws, i))
    add('IAM policy', found['policy'], lambda i: remove_policy(aws, i))
    if not found['oidc_other_users']:
        add('GitHub sign-in provider', found['oidc'], lambda i: aws('iam', 'delete-open-id-connect-provider', '--open-id-connect-provider-arn', i))
    add('Terraform state bucket', found['state_bucket'], lambda i: remove_bucket(aws, i, say))
    return rows


def remove_profile(aws, name):
    profile = aws('iam', 'get-instance-profile', '--instance-profile-name', name)['InstanceProfile']
    for role in profile.get('Roles', []):
        aws('iam', 'remove-role-from-instance-profile', '--instance-profile-name', name, '--role-name', role['RoleName'])
    aws('iam', 'delete-instance-profile', '--instance-profile-name', name)


def leftovers(found):
    """What a finished removal must not leave. Keys pending deletion and a shared sign-in provider are expected."""
    keys = ['stores', 'state_bucket', 'roles', 'instance_profile', 'policy', 'keys', 'document', 'vpcs', 'addresses', 'gateways', 'nats', 'unlisted']
    if not found['oidc_other_users']:
        keys.append('oidc')
    return ['%s %s' % (key, item) for key in keys for item in found[key]]


def remove(aws, config, found, say=print, sleep=time.sleep):
    plan = steps(aws, found, say)
    failed = False
    for label, action, result in plan:
        if failed:
            say('NOT ATTEMPTED  ' + label)
            continue
        say('removing       ' + label)
        try:
            action()
            say('%-13s  %s' % (result, label))
        except (Failure, subprocess.TimeoutExpired) as error:
            say('FAILED         %s\n               %s' % (label, error))
            failed = True
    if failed:
        say('\nFAIL: fix the cause and run the same command again.')
        return 1
    for attempt in range(6):
        left = leftovers(discover(aws, config))
        if not left:
            say('\nPASS: nothing from the setup remains%s.' % (
                ' except keys waiting %d days to be deleted' % KMS_PENDING_DAYS if found['keys'] or found['keys_pending'] else ''))
            return 0
        sleep(10)
    say('\nFAIL: still present after removal:\n  ' + '\n  '.join(left))
    return 1


def show(aws, found, repository, say=print):
    rows = steps(aws, found)
    say('Will remove:' if rows else 'Nothing from the setup is left to remove.')
    for label, _, result in rows:
        say('  %s%s' % (label, ' (deleted after %d days)' % KMS_PENDING_DAYS if result == 'SCHEDULED' else ''))
    for key in found['keys_pending']:
        say('Already scheduled for deletion: key ' + key)
    if found['oidc'] and found['oidc_other_users']:
        say('Will keep the GitHub sign-in provider; other roles use it: ' + ', '.join(found['oidc_other_users']))
    say('Not touched: your Route 53 hosted zone and its delegation; GitHub secrets in %s (remove them in the repository settings); local files under private/.' % repository)


def main(argv=None, aws_factory=Aws, run=command, ask=input, say=print):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--profile', required=True, help='AWS CLI profile with administrator access')
    parser.add_argument('--config', default=str(kit_environments.CONFIG), help='the config that created the setup')
    parser.add_argument('--apply', action='store_true', help='delete; without it nothing changes')
    args = parser.parse_args(argv)
    try:
        config = kit_environments.load(args.config)
        account, region = config['aws']['account_id'], config['aws']['region']
        aws = aws_factory(args.profile, region)
        identity = aws('sts', 'get-caller-identity')
        if identity.get('Account') != account:
            say('BLOCKED: profile %s is not for the configured account %s.' % (args.profile, account))
            return 2
        say('Account %s, region %s, shared base %s\n' % (account, region, config['shared_base']['id']))
        found = discover(aws, config)
        repository = config['github']['repository']
        show(aws, found, repository, say)
        if not steps(aws, found):
            return 0
        problems = blockers(aws, config, found, run)
        if problems:
            say('\nBLOCKED, nothing was changed:\n  ' + '\n  '.join(problems))
            return 2
        if not args.apply:
            say('\nListing only; nothing was changed. Add --apply to remove.')
            return 0
        say('\nThis PERMANENTLY deletes the items above, including stored records, credentials and certificates.')
        try:
            typed = ask('Type the account ID to continue: ').strip()
        except EOFError:
            typed = ''
        if typed != account:
            say('Not confirmed; nothing was changed.')
            return 2
        say('')
        return remove(aws, config, found, say)
    except (Failure, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        say('ERROR: %s: %s' % (type(error).__name__, error))
        return 1


if __name__ == '__main__':
    sys.exit(main())

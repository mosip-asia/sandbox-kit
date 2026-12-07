#!/usr/bin/env python3
"""Read-only, fail-closed reporting for the future GitHub orchestrator.

A passing configuration or GitHub context does not authorize an operation. Several
required live checks are intentionally unimplemented, so this command cannot yet
return a passing report and must not be used as an apply gate by itself.
"""
import argparse
import base64
import binascii
import configparser
import ipaddress
import json
import os
import re
import subprocess
import tempfile
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
import kit_environments as ke
import kit_machines
import orchestrator_actor


class CheckFailure(Exception):
    """A check failed. Its exception text is deliberately never reported."""


def managed_type_summary(resources):
    """Summarize Terraform owner types without exposing state values or resource names."""
    counts = {}
    instances = {}
    for row in resources:
        kind = row.get('type') if isinstance(row, dict) else None
        if not isinstance(kind, str) or not re.fullmatch(r'[A-Za-z0-9_]{1,80}', kind):
            kind = 'unknown'
        counts[kind] = counts.get(kind, 0) + 1
        values = row.get('instances') if isinstance(row, dict) else None
        instances[kind] = instances.get(kind, 0) + (len(values) if isinstance(values, list) else -1)
    return ('managed_types=' + ','.join('%s:%d' % item for item in sorted(counts.items())) +
            ',managed_instances=' + ','.join('%s:%d' % item for item in sorted(instances.items())))


# Where each check's input comes from, so a failure names the input and its source and never a value.
SOURCES = {'config': 'repository config', 'github_context': 'github context', 'actor': 'github context', 'authorization': 'protected store',
           'identity': 'aws read', 'bucket_versioning': 'aws read', 'bucket_encryption': 'aws read', 'shared_base': 'aws read', 'gateway_private_source': 'aws read',
           'hosted_zone': 'aws read', 'public_entry_permissions': 'aws read', 'shared_base_and_storage': 'aws read', 'capacity_offerings': 'aws read', 'capacity_quota': 'aws read',
           'external_store': 'protected store', 'tls_material': 'protected store (tls pair)', 'caches': 'protected store (artifact and data caches)',
           'environment_guard_absent': 'protected state', 'environment_listing_complete': 'protected state',
           'environment_listing_unlocked': 'protected state', 'environment_state_empty': 'protected state',
           'chain_ownership_absent': 'protected store', 'chain_and_environment_state': 'protected store',
           'KIT_WIREGUARD_CONFIG': 'repository secret', 'runner_vpn': 'aws read', 'captcha_pair': 'repository secret'}
SECRET_NAME = re.compile(r'^[A-Z][A-Z0-9_]{3,60}$')


def source_of(name):
    return 'repository secret' if SECRET_NAME.match(name) and name not in SOURCES else SOURCES.get(name, 'unclassified')


def by_source(checks):
    """pass/fail/blocked counts per source category, and the inputs that are missing or wrong, named with their source (no value)."""
    counts, missing = {}, []
    for name, row in checks.items():
        source = row.get('source') or source_of(name)
        slot = counts.setdefault(source, {'passed': 0, 'failed': 0, 'blocked': 0})
        slot[row['status']] += 1
        if row['status'] == 'failed' and source.startswith(('repository secret', 'protected store')):
            missing.append({'name': name, 'source': source, **({'code': row['code']} if row.get('code') else {})})
    return {'by_source': counts, 'missing_inputs': missing}


def run_checks(checks):
    """Run ordered (name, prerequisites, callable) checks without exposing values.

    A missing implementation is a failure, not a successful no-op. A prerequisite
    must precede its dependent, and malformed graphs fail rather than bypassing a
    check. Check failures and exceptions do not prevent independent checks running.
    """
    results = {}
    for name, dependencies, function in checks:
        if name in results or any(dep not in results for dep in dependencies):
            raise ValueError('Invalid preflight check graph')
        blocked = next((dep for dep in dependencies if results[dep]['status'] != 'passed'), None)
        if blocked:
            results[name] = {'status': 'blocked', 'blocked_by': blocked}
        elif function is None:
            results[name] = {'status': 'failed', 'reason': 'not_implemented'}
        else:
            try:
                function()
            except Exception:
                # Errors may contain credentials or user-supplied input. Never print them.
                results[name] = {'status': 'failed', 'reason': 'check_failed'}
                # Only a bare AWS error-code token may be reported; never the message.
                code = getattr(sys.exc_info()[1], 'code', None)
                if isinstance(code, str) and re.fullmatch(r'[A-Za-z0-9]{1,40}', code):
                    results[name]['code'] = code
                diagnostic = getattr(sys.exc_info()[1], 'diagnostic', None)
                if isinstance(diagnostic, str) and re.fullmatch(r'managed_types=[A-Za-z0-9_,:=]{1,180}', diagnostic):
                    results[name]['diagnostic'] = diagnostic
            else:
                results[name] = {'status': 'passed'}
    for name, row in results.items():
        row['source'] = source_of(name)
    return {'passed': bool(results) and all(r['status'] == 'passed' for r in results.values()),
            'checks': results, **by_source(results)}


def wireguard_config(value):
    """Check the runner peer format without executing wg-quick or accepting hooks."""
    if not isinstance(value, str) or not value.strip() or len(value) > 16384:
        raise CheckFailure()
    try:
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        parser.read_string(value)
        if parser.defaults() or parser.sections() != ['Interface', 'Peer']:
            raise CheckFailure()
        interface, peer = parser['Interface'], parser['Peer']
        if (not {'address', 'privatekey'} <= set(interface) or
                not set(interface) <= {'address', 'privatekey', 'mtu'} or
                not {'publickey', 'endpoint', 'allowedips'} <= set(peer) or
                not set(peer) <= {'publickey', 'endpoint', 'allowedips', 'persistentkeepalive'}):
            raise CheckFailure()
        for value in (interface['privatekey'], peer['publickey']):
            key = base64.b64decode(value, validate=True)
            if len(key) != 32 or not any(key):
                raise CheckFailure()
        for value in interface['address'].split(','):
            ipaddress.ip_interface(value.strip())
        for value in peer['allowedips'].split(','):
            ipaddress.ip_network(value.strip(), strict=False)
        endpoint = re.fullmatch(r'(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+):([0-9]{1,5})', peer['endpoint'])
        if not endpoint or not 1 <= int(endpoint.group(2)) <= 65535:
            raise CheckFailure()
        if endpoint.group(1).startswith('['):
            ipaddress.IPv6Address(endpoint.group(1)[1:-1])
        if 'mtu' in interface and not 576 <= int(interface['mtu']) <= 9000:
            raise CheckFailure()
        if 'persistentkeepalive' in peer and not 0 <= int(peer['persistentkeepalive']) <= 65535:
            raise CheckFailure()
    except (configparser.Error, ValueError, binascii.Error, KeyError):
        raise CheckFailure() from None


class AwsReadFailed(RuntimeError):
    """A read call failed; only the bare AWS error-code token is retained."""
    def __init__(self, code):
        super().__init__('AWS read failed')
        self.code = code


def aws_read(*args, region):
    """Run only the read calls selected by this module, never exposing error output."""
    result = subprocess.run(['aws', '--no-cli-pager', '--region', region, *args, '--output', 'json'],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            check=False, timeout=300)
    if result.returncode:
        match = re.search(r'An error occurred \(([A-Za-z0-9]{1,40})\)',
                          result.stderr.decode('utf-8', 'replace'))
        raise AwsReadFailed(match.group(1) if match else 'Unknown')
    return json.loads(result.stdout)


class AwsCliClient:
    """Small boto-style adapter over the AWS CLI for read-only verifier calls."""
    def __init__(self, service, call):
        self.service, self.call = service, call

    def __getattr__(self, operation):
        def invoke(**parameters):
            argv = [self.service, re.sub(r'([a-z0-9])([A-Z])', r'\1-\2', operation).lower().replace('_', '-')]
            for name, value in parameters.items():
                flag = re.sub(r'([a-z0-9])([A-Z])', r'\1-\2', name).lower().replace('_', '-')
                argv.extend(('--' + flag, str(value)))
            return self.call(*argv)
        return invoke


def report(environment, config_path=None, actions=None, secrets=None, aws=aws_read,
           event=None, authorization_id=None, lifecycle_scope=None,
           run_id=None, authorization_reader=None, now=None):
    """Inspect registered configuration and Actions repository/ref, then fail closed.

    AWS calls are read-only. Remaining checks fail closed until implemented.
    """
    context = {}
    secrets = secrets if isinstance(secrets, dict) else {}

    def configuration():
        config = ke.load(config_path)
        problems = ke.check(config)
        if any('public_access' in problem or 'public access' in problem for problem in problems):
            failure = CheckFailure()
            failure.code = 'InvalidPublicAccessSelection'
            raise failure
        if problems or environment not in config.get('environments', {}):
            raise CheckFailure()
        try:
            ke.selected_public_applications(environment, config)
        except ValueError:
            failure = CheckFailure()
            failure.code = 'PublicAccessLifecycleUnavailable'
            raise failure from None
        ke.operation_scope(environment, config)
        context['config'] = config

    def github_context():
        if not isinstance(actions, dict):
            raise CheckFailure()
        github = context['config']['github']
        if (actions.get('repository') != github['repository'] or
                actions.get('ref') != 'refs/heads/' + github['branch']):
            raise CheckFailure()

    def actor():
        # The parent browser-dispatch job authenticated and persisted the actor.
        # The called workflow's event is `workflow_call`, so it is not the
        # original workflow_dispatch event and cannot be checked a second time.
        if isinstance(authorization_id, str) and authorization_id:
            return
        orchestrator_actor.verify_actor(context['config'], actions, event)

    def cloud(*args):
        return aws(*args, region=context['config']['aws']['region'])

    def identity():
        config = context['config']
        caller = cloud('sts', 'get-caller-identity')
        account = config['aws']['account_id']
        role = ke.identifiers(environment, config)['role_name']
        if (caller.get('Account') != account or not re.fullmatch(
                r'arn:aws:sts::' + re.escape(account) + r':assumed-role/' +
                re.escape(role) + r'/[^/]+', caller.get('Arn', ''))):
            raise CheckFailure()

    def bucket_versioning():
        bucket = context['config']['aws']['state_bucket']
        if cloud('s3api', 'get-bucket-versioning', '--bucket', bucket).get('Status') != 'Enabled':
            raise CheckFailure()

    def bucket_encryption():
        bucket = context['config']['aws']['state_bucket']
        data = cloud('s3api', 'get-bucket-encryption', '--bucket', bucket)
        rules = data['ServerSideEncryptionConfiguration']['Rules']
        if not rules or any(rule['ApplyServerSideEncryptionByDefault']['SSEAlgorithm']
                            not in ('AES256', 'aws:kms', 'aws:kms:dsse') for rule in rules):
            raise CheckFailure()

    def shared_base():
        config = context['config']
        base = ke.shared_identifiers(config)['id']
        bucket = config['aws']['state_bucket']
        key = 'shared/%s/base/terraform.tfstate' % base
        # The state may contain secrets. Keep it in a private temporary directory,
        # never in the report, command output, or an uploaded artifact.
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'state.json')
            cloud('s3api', 'get-object', '--bucket', bucket, '--key', key, path)
            state = json.loads(Path(path).read_text())
        entry = state['outputs']['contract']
        contract = entry['value']
        handoff = contract['resource_handoff']
        if (entry.get('sensitive', False) is not False or contract['shared_base_id'] != base or
                contract['state_key'] != key or handoff['shared_base_id'] != base):
            raise CheckFailure()
        vpc = handoff['vpc_id']
        subnets = handoff['private_subnet_ids']
        zones = config['network']['availability_zones']
        if (not re.fullmatch(r'vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})', vpc) or
                not isinstance(subnets, dict) or set(subnets) != {str(i) for i in range(len(zones))}):
            raise CheckFailure()
        vpcs = cloud('ec2', 'describe-vpcs', '--vpc-ids', vpc)['Vpcs']
        if len(vpcs) != 1 or vpcs[0]['VpcId'] != vpc or vpcs[0]['State'] != 'available':
            raise CheckFailure()
        for index, zone in enumerate(zones):
            subnet = subnets[str(index)]
            if not re.fullmatch(r'subnet-(?:[0-9a-f]{8}|[0-9a-f]{17})', subnet):
                raise CheckFailure()
            rows = cloud('ec2', 'describe-subnets', '--subnet-ids', subnet)['Subnets']
            if (len(rows) != 1 or rows[0]['SubnetId'] != subnet or rows[0]['VpcId'] != vpc or
                    rows[0]['AvailabilityZone'] != zone or rows[0]['State'] != 'available'):
                raise CheckFailure()

        context['shared_vpc'] = vpc

    def gateway_private_source():
        # The private probe is also the exact SNAT source allowed into machines.
        # Identify the running shared host independently, then check its VPC and IP.
        config = context['config']
        base = ke.shared_identifiers(config)['id']
        response = cloud('ec2', 'describe-instances', '--filters',
                         'Name=tag:KitSharedBase,Values=' + base,
                         'Name=tag:KitRole,Values=wireguard',
                         'Name=instance-state-name,Values=running')
        hosts = [host for reservation in response['Reservations'] for host in reservation['Instances']]
        if len(hosts) != 1:
            failure = CheckFailure()
            failure.code = 'GatewayIdentityMismatch'
            raise failure
        host = hosts[0]
        tags = {tag['Key']: tag['Value'] for tag in host.get('Tags', [])}
        if (host.get('State', {}).get('Name') != 'running' or host.get('VpcId') != context['shared_vpc'] or
                tags.get('KitSharedBase') != base or tags.get('KitRole') != 'wireguard'):
            failure = CheckFailure()
            failure.code = 'GatewayIdentityMismatch'
            raise failure
        if host.get('PrivateIpAddress') != config['access']['private_probe_ip']:
            failure = CheckFailure()
            failure.code = 'GatewayPrivateIpMismatch'
            raise failure

    def hosted_zone():
        zone = context['config']['dns']['hosted_zone_id']
        data = cloud('route53', 'get-hosted-zone', '--id', zone)
        if data['HostedZone']['Id'].split('/')[-1] != zone:
            raise CheckFailure()

    def public_entry_permissions():
        # The roles get the public-entry permissions from the one-time setup, for the single environment that selects public access.
        # After the selection moves to another environment the setup must be applied again; without this check the deployment runs to
        # the register step before the missing read is noticed. The load balancer reads are granted only by the public-entry policy, so a
        # denied read means the setup was not applied for this environment. An entry that does not exist yet is the expected answer.
        # The DNS policy moves with it in the same setup apply; a read call cannot tell it apart, because the base role already lists
        # record sets.
        config = context['config']
        if not ke.selected_public_applications(environment, config):
            return
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import public_entry_status
        name = public_entry_status.entry_name(environment)
        reads = ((('elbv2', 'describe-load-balancers', '--names', name), 'LoadBalancerNotFound'),
                 (('elbv2', 'describe-target-groups', '--names', name), 'TargetGroupNotFound'))
        for arguments, absent in reads:
            try:
                cloud(*arguments)
            except AwsReadFailed as error:
                if error.code == absent:
                    continue
                failure = CheckFailure()
                failure.code = ('PublicEntryPermissionsMissing' if error.code in ('AccessDenied', 'AccessDeniedException', 'UnauthorizedOperation', 'UnauthorizedAccess')
                                else error.code)
                raise failure from None

    def external_store():
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import protected_store_verifier
        config = context['config']
        names = ke.identifiers(environment, config)
        bucket = ke.chain_store_bucket_name(environment, config)
        client = lambda service: AwsCliClient(service, cloud)
        if not protected_store_verifier.verify(
                client('s3api'), client('iam'), client('kms'), client('sts'),
                bucket=bucket, account=config['aws']['account_id'], role=names['role_name'],
                environment=environment, state_bucket=config['aws']['state_bucket'],
                shared_base=config['shared_base']['id'], region=config['aws']['region']):
            raise CheckFailure()

    def authorization():
        if (not isinstance(authorization_id, str) or not authorization_id or
                not isinstance(lifecycle_scope, str) or not isinstance(run_id, str) or
                not isinstance(actions, dict)):
            raise CheckFailure()
        import chain_authorization_dispatch
        if authorization_reader is None:
            store = chain_authorization_dispatch.authorization_store(
                environment, context['config'], cloud=cloud)
            record, _, _ = store.read(authorization_id)
        else:
            record = authorization_reader(authorization_id)
        chain_authorization_dispatch.validate_current_scope(
            record, environment=environment, lifecycle_scope=lifecycle_scope,
            actions=actions, run_id=run_id, config=context['config'],
            config_path=config_path, now=now)

    def shared_storage():
        # Composite of the independently reported shared-base, bucket and protected-store checks.
        return None

    def state_listing_empty(key_of):
        config = context['config']
        names = ke.identifiers(environment, config)
        listing = cloud('s3api', 'list-objects-v2', '--bucket', config['aws']['state_bucket'],
                        '--prefix', key_of(names), '--max-keys', '1')
        if listing.get('Contents') or listing.get('KeyCount', 0):
            raise CheckFailure()

    def environment_keys():
        # Only each layer's state and lock keys matter; the wider prefix holds preserved history.
        config = context['config']
        base = ke.identifiers(environment, config)['state_prefix']
        keys = []
        for layer in ('machines', 'platform', 'mosip'):
            listing = cloud('s3api', 'list-objects-v2', '--bucket', config['aws']['state_bucket'],
                            '--prefix', base + '/' + layer + '/terraform.tfstate', '--max-items', '50')
            rows = listing.get('Contents') or []
            if (listing.get('IsTruncated') is True or listing.get('NextToken') or
                    not isinstance(rows, list) or len(rows) >= 50):
                raise CheckFailure()
            keys.extend(row['Key'] for row in rows)
        return keys

    def environment_listing_complete():
        environment_keys()

    def environment_listing_unlocked():
        # Historical objects (evidence, retired state) are preserved; only a held lock refuses.
        if any(key.endswith('.tflock') for key in environment_keys()):
            raise CheckFailure()

    def environment_state_empty():
        # Every Terraform state in the prefix must hold no resources.
        bucket = context['config']['aws']['state_bucket']
        with tempfile.TemporaryDirectory() as directory:
            for index, key in enumerate(k for k in environment_keys() if k.endswith('.tfstate')):
                path = str(Path(directory) / ('state-%d.json' % index))
                cloud('s3api', 'get-object', '--bucket', bucket, '--key', key, path)
                state = json.loads(Path(path).read_text())
                if not isinstance(state, dict) or not isinstance(state.get('resources'), list):
                    failure = CheckFailure()
                    failure.code = 'StateMalformed'
                    raise failure
                # State can retain managed resource blocks with no instances after state cleanup.
                # Those rows own nothing. Reject malformed rows, then gate only live instances.
                managed = []
                malformed = False
                for row in state['resources']:
                    if not isinstance(row, dict) or row.get('mode') not in ('data', 'managed'):
                        malformed = True
                        break
                    if row['mode'] == 'data':
                        continue
                    instances = row.get('instances')
                    if not isinstance(instances, list):
                        malformed = True
                        break
                    if instances:
                        managed.append(row)
                if malformed:
                    failure = CheckFailure()
                    failure.code = 'StateMalformed'
                    raise failure
                if managed:
                    failure = CheckFailure()
                    layer = key.split('/')[-2] if key.count('/') >= 2 else 'unknown'
                    failure.code = ('Has%d%s' % (len(managed), re.sub(r'[^A-Za-z0-9]', '', layer)))[:40]
                    failure.diagnostic = managed_type_summary(managed)
                    raise failure

    def chain_ownership_absent():
        # No ownership object, or exactly one live version whose record was explicitly released.
        config = context['config']
        key = 'environments/' + environment + '/chain-ownership.json'
        bucket = ke.chain_store_bucket_name(environment, config)
        history = cloud('s3api', 'list-object-versions', '--bucket', bucket, '--prefix', key, '--no-paginate')
        if history.get('IsTruncated') is not False or history.get('DeleteMarkers'):
            raise CheckFailure()
        versions = history.get('Versions') or []
        if not versions:
            return
        # Earlier versions are history (a held record, then its release); only the latest decides.
        if (any(row.get('Key') != key for row in versions) or
                len([row for row in versions if row.get('IsLatest') is True]) != 1):
            raise CheckFailure()
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'ownership.json')
            cloud('s3api', 'get-object', '--bucket', bucket, '--key', key, path)
            record = json.loads(Path(path).read_text())
        if not isinstance(record, dict) or record.get('status') != 'released':
            failure = CheckFailure()
            failure.code = 'HeldByAChain'
            raise failure

    def chain_state():
        # Composite of the three independently reported fresh-start checks.
        return None

    def caches():
        # The artifact cache may be empty or partial on a fresh fork: the chain's prepare step fetches what is missing from
        # the pinned sources before any capacity is created. What it cannot repair is refused here: a cache whose state is
        # ambiguous, an entry the cache cannot hold, and a locked artifact with no pinned source. The master-data cache is
        # produced on demand by its own workflow and is not judged here.
        import artifact_cache
        import chain_store_aws_cli
        config = context['config']
        client = chain_store_aws_cli.ChainStoreAwsCli(config['aws']['region'])
        root = Path(__file__).resolve().parents[2]
        lock_bytes = (root / 'upstream-lock.json').read_bytes()
        try:
            result = artifact_cache.inspect(client, ke.chain_store_bucket_name(environment, config),
                                            config['aws']['account_id'], environment, lock_bytes,
                                            artifact_cache.os_input_bytes(root),
                                            reference=ke.environment(environment, config)['profile'] == 'rdi-reference', root=root)
        except artifact_cache.ArtifactFailure:
            failure = CheckFailure()
            failure.code = 'AmbiguousArtifactCache'
            raise failure from None
        if result['uncovered']:
            failure = CheckFailure()
            failure.code = 'Uncovered' + ''.join(part.capitalize() for part in result['uncovered'][0].split('_'))
            raise failure
        if result['unaccounted']:
            failure = CheckFailure()
            failure.code = 'UnaccountedArtifact'
            raise failure

    def tls_material():
        # Provided-mode certificates must already sit in the protected store and be usable now.
        import chain_store_aws_cli
        import tls_store
        config = context['config']
        selected = config['environments'][environment]
        if selected.get('tls', {}).get('mode') != 'provided':
            raise CheckFailure()
        domain = environment + '.' + selected.get('dns_suffix', config['dns']['dns_suffix'])
        client = chain_store_aws_cli.ChainStoreAwsCli(config['aws']['region'])
        try:
            tls_store.check(client, ke.chain_store_bucket_name(environment, config), config['aws']['account_id'],
                            environment, domain, selected['profile'])
        except tls_store.TlsRefused as refusal:
            failure = CheckFailure()
            failure.code = refusal.code
            raise failure from None

    def capacity_machines():
        config = context['config']
        selected = config['environments'][environment]
        groups = kit_machines.environment_vms(selected['profile'], selected['size'])
        types = kit_machines.instance_types()
        if not groups or any(type(row['count']) is not int or row['count'] <= 0 or
                             row['instance_type'] not in types for row in groups.values()):
            raise CheckFailure()
        return groups, types

    def capacity_offerings():
        # The first stage has not selected a subnet yet. Require at least one
        # configured AZ offering every selected type; the selected AZ must be
        # checked again before planning and applying.
        groups, _ = capacity_machines()
        kinds = {row['instance_type'] for row in groups.values()}
        zones = context['config']['network']['availability_zones']
        if not zones or any(not isinstance(zone, str) or not zone for zone in zones):
            raise CheckFailure()
        offered = cloud('ec2', 'describe-instance-type-offerings', '--location-type', 'availability-zone',
                        '--filters', 'Name=location,Values=' + ','.join(zones),
                        'Name=instance-type,Values=' + ','.join(sorted(kinds)))
        pairs = {(row['Location'], row['InstanceType']) for row in offered['InstanceTypeOfferings']}
        if not any(all((zone, kind) in pairs for kind in kinds) for zone in zones):
            raise CheckFailure()

    def capacity_quota():
        groups, types = capacity_machines()
        def cpus(kind):
            value = types[kind]['vcpu']
            if type(value) is not int or value <= 0:
                raise CheckFailure()
            return value
        needed = sum(row['count'] * cpus(row['instance_type']) for row in groups.values())
        quota = cloud('service-quotas', 'get-service-quota', '--service-code', 'ec2',
                      '--quota-code', 'L-1216C47A')['Quota']['Value']
        if type(quota) not in (int, float) or not 0 < quota < float('inf'):
            raise CheckFailure()
        instances = cloud('ec2', 'describe-instances', '--filters',
                          'Name=instance-state-name,Values=pending,running')
        running = sum(cpus(row['InstanceType']) for reservation in instances['Reservations']
                      for row in reservation['Instances'])
        reservations = cloud('ec2', 'describe-capacity-reservations', '--filters', 'Name=state,Values=active')
        reserved = 0
        for row in reservations['CapacityReservations']:
            count = row['AvailableInstanceCount']
            if type(count) is not int or count < 0:
                raise CheckFailure()
            reserved += cpus(row['InstanceType']) * count
        if running + reserved + needed > quota:
            raise CheckFailure()

    def wireguard():
        wireguard_config(secrets.get('KIT_WIREGUARD_CONFIG'))

    def captcha_value(name):
        registered = context['config']['environments'][environment]
        required = registered['esignet']['captcha'] or registered.get('optional_groups', {}).get('esignet', False)
        value = secrets.get(name)
        if value is None or value == '':
            if required:
                raise CheckFailure()
        elif not isinstance(value, str) or not value.strip() or value != value.strip() or any(c.isspace() for c in value):
            raise CheckFailure()

    def mosip_captcha_value(name):
        # MOSIP pre-registration CAPTCHA is off unless the environment declares `mosip_captcha: true`. Declared on, it runs with a real key
        # pair that only the owner can supply, so a missing value is refused by name here, before anything is planned. Declared off
        # (the default), no key is needed and none is read: the review carries explicitly empty values instead.
        if not context['config']['environments'][environment].get('mosip_captcha', False):
            return
        value = secrets.get(name)
        if not isinstance(value, str) or not value.strip() or value != value.strip() or any(c.isspace() for c in value):
            raise CheckFailure()

    def captcha_pair():
        values = [bool(secrets.get(name)) for name in ('ESIGNET_CAPTCHA_SITE_KEY', 'ESIGNET_CAPTCHA_SECRET_KEY')]
        if values[0] != values[1]:
            raise CheckFailure()
    actor_dependencies = ('config', 'github_context', 'authorization') if authorization_id else ('config', 'github_context')
    return run_checks([
        ('config', (), configuration),
        ('KIT_WIREGUARD_CONFIG', (), wireguard),
        ('ESIGNET_CAPTCHA_SITE_KEY', ('config',), lambda: captcha_value('ESIGNET_CAPTCHA_SITE_KEY')),
        ('ESIGNET_CAPTCHA_SECRET_KEY', ('config',), lambda: captcha_value('ESIGNET_CAPTCHA_SECRET_KEY')),
        ('MOSIP_CAPTCHA_SITE_KEY', ('config',), lambda: mosip_captcha_value('MOSIP_CAPTCHA_SITE_KEY')),
        ('MOSIP_CAPTCHA_SECRET_KEY', ('config',), lambda: mosip_captcha_value('MOSIP_CAPTCHA_SECRET_KEY')),
        ('captcha_pair', ('config',), captcha_pair),
        ('github_context', ('config',), github_context),
        ('identity', ('config', 'github_context'), identity),
        ('authorization', ('config', 'identity'), authorization),
        ('actor', actor_dependencies, actor),
        ('bucket_versioning', ('config', 'identity'), bucket_versioning),
        ('bucket_encryption', ('config', 'identity'), bucket_encryption),
        ('shared_base', ('config', 'identity'), shared_base),
        ('gateway_private_source', ('shared_base',), gateway_private_source),
        ('hosted_zone', ('config', 'identity'), hosted_zone),
        ('public_entry_permissions', ('config', 'identity'), public_entry_permissions),
        ('external_store', ('config', 'identity'), external_store),
        ('tls_material', ('config', 'identity', 'external_store'), tls_material),
        ('shared_base_and_storage', ('bucket_versioning', 'bucket_encryption', 'shared_base', 'external_store'), shared_storage),
        ('caches', ('config', 'identity', 'external_store'), caches),
        ('capacity_offerings', ('config', 'identity'), capacity_offerings),
        ('capacity_quota', ('config', 'identity'), capacity_quota),
        ('environment_guard_absent', ('config', 'identity'), lambda: state_listing_empty(lambda n: n['guard_key'])),
        ('environment_listing_complete', ('config', 'identity'), environment_listing_complete),
        ('environment_listing_unlocked', ('environment_listing_complete',), environment_listing_unlocked),
        ('environment_state_empty', ('environment_listing_unlocked',), environment_state_empty),
        ('chain_ownership_absent', ('config', 'identity'), chain_ownership_absent),
        ('chain_and_environment_state', ('environment_guard_absent', 'environment_listing_complete', 'environment_listing_unlocked', 'environment_state_empty', 'chain_ownership_absent', 'authorization'), chain_state),
    ])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--config', type=Path)
    args = parser.parse_args(argv)
    actions = {'repository': os.environ.get('GITHUB_REPOSITORY'), 'ref': os.environ.get('GITHUB_REF'),
               'sha': os.environ.get('GITHUB_SHA'),
               'event_name': os.environ.get('GITHUB_EVENT_NAME'), 'actor': os.environ.get('GITHUB_ACTOR'),
               'actor_id': os.environ.get('GITHUB_ACTOR_ID'),
               'triggering_actor': os.environ.get('GITHUB_TRIGGERING_ACTOR')}
    try:
        event = json.loads(Path(os.environ.get('GITHUB_EVENT_PATH', '')).read_text())
    except (OSError, ValueError):
        event = None
    secrets = {name: os.environ.get(name) for name in ('KIT_WIREGUARD_CONFIG', 'ESIGNET_CAPTCHA_SITE_KEY', 'ESIGNET_CAPTCHA_SECRET_KEY',
                                                    'MOSIP_CAPTCHA_SITE_KEY', 'MOSIP_CAPTCHA_SECRET_KEY')}
    result = report(args.environment, args.config, actions, secrets, event=event,
                    authorization_id=os.environ.get('KIT_AUTHORIZATION_ID'),
                    lifecycle_scope=os.environ.get('KIT_LIFECYCLE_SCOPE'),
                    run_id=os.environ.get('GITHUB_RUN_ID'))
    print(json.dumps(result, sort_keys=True))
    try:                                    # a bounded by-source table in the step log (stderr; stdout is the JSON report): names and counts only
        lines = ['Preflight by source (passed/failed/blocked):']
        lines += ['  %s: %d/%d/%d' % (k, v['passed'], v['failed'], v['blocked']) for k, v in sorted(result['by_source'].items())]
        lines += ['Missing or invalid inputs (name, source): ' + (', '.join('%s (%s)' % (m['name'], m['source']) for m in result['missing_inputs']) or 'none')]
        print('\n'.join(lines), file=sys.stderr)
    except Exception:
        pass
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())

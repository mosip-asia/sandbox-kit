"""Prepare capacity inputs from the generation's retained SSH key and shared state.

The caller must establish the generation and independent storage protections before
calling this module. No plan, apply, or authorization is performed here.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import runner_machine_tfvars as machines
import kit_environments as ke


def verify_public_network(config, handoff, ec2):
    """Verify public subnets and their live Internet Gateway routes without making changes."""
    subnet_ids = machines.public_subnet_ids(config, handoff)
    try:
        vpc = handoff['vpc_id']
        declared_zones = config['network']['availability_zones']
        declared_cidrs = config['network']['public_subnet_cidrs']
        if (len(declared_zones) != len(subnet_ids) or len(declared_cidrs) != len(subnet_ids) or
                not isinstance(vpc, str) or not re.fullmatch(r'vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})', vpc)):
            raise ValueError()
        rows = ec2.describe_subnets(SubnetIds=subnet_ids)['Subnets']
        if len(rows) != len(subnet_ids) or {row['SubnetId'] for row in rows} != set(subnet_ids):
            raise ValueError()
        by_id = {row['SubnetId']: row for row in rows}
        for index, subnet_id in enumerate(subnet_ids):
            subnet = by_id[subnet_id]
            if (subnet['VpcId'] != vpc or subnet['State'] != 'available' or
                    subnet['AvailabilityZone'] != declared_zones[index] or subnet['CidrBlock'] != declared_cidrs[index]):
                raise ValueError()
        tables, token, tokens = [], None, set()
        while True:
            request = {'Filters': [{'Name': 'vpc-id', 'Values': [vpc]}]}
            if token:
                request['NextToken'] = token
            page = ec2.describe_route_tables(**request)
            tables.extend(page['RouteTables'])
            token = page.get('NextToken')
            if not token:
                break
            if not isinstance(token, str) or token in tokens:
                raise ValueError()
            tokens.add(token)
        routes = {}
        for table in tables:
            if table['VpcId'] != vpc:
                raise ValueError()
            for association in table.get('Associations', []):
                subnet_id = association.get('SubnetId')
                if subnet_id in subnet_ids:
                    if subnet_id in routes or association.get('AssociationState', {}).get('State') != 'associated':
                        raise ValueError()
                    routes[subnet_id] = table.get('Routes', [])
        if set(routes) != set(subnet_ids):
            raise ValueError()
        gateways = set()
        for subnet_id in subnet_ids:
            default = [route for route in routes[subnet_id] if route.get('DestinationCidrBlock') == '0.0.0.0/0']
            if (len(default) != 1 or default[0].get('State') != 'active' or
                    not re.fullmatch(r'igw-(?:[0-9a-f]{8}|[0-9a-f]{17})', str(default[0].get('GatewayId', '')))):
                raise ValueError()
            gateways.add(default[0]['GatewayId'])
        if len(gateways) != 1:
            raise ValueError()
        gateway_id = gateways.pop()
        attached = ec2.describe_internet_gateways(InternetGatewayIds=[gateway_id])['InternetGateways']
        if (len(attached) != 1 or attached[0]['InternetGatewayId'] != gateway_id or
                not any(row.get('VpcId') == vpc and row.get('State') == 'available' for row in attached[0].get('Attachments', []))):
            raise ValueError()
        return subnet_ids
    except (KeyError, TypeError, IndexError, ValueError):
        raise ValueError('Public subnets or their Internet Gateway routes differ from the shared base') from None


def _keypair():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(path)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return path.read_bytes()


def _public(private):
    # Derive the public key from the retained private key, never from a proposal.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'key'
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(private)
        result = subprocess.run(['ssh-keygen', '-y', '-f', str(path)], check=True,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return machines._public_key(result.stdout.decode('ascii').strip())


def retained_public_key(store):
    """Read the existing winner first, or conditionally create a new private key.

    Concurrent first creators may each generate a candidate, but only the stored
    winner is used. Ambiguous history and unverified protection always fail closed.
    """
    name = 'ssh-private-key'
    store._versioning()
    history = store._history(store._key(name))
    if history:
        private, version = store.read(name)
    else:
        private, version = store.create_or_read(name, _keypair())
    return _public(private), version


def prepare(environment, config, store, session, subnet_key, output_path, *,
            protected_bucket, deployment_generation):
    """Read the configured shared state, verify its subnet, and write tfvars.

    Clients are created from one authenticated session. The expected owner is
    enforced on S3, and account and region are checked before use.
    """
    scope = ke.operation_scope(environment, config)
    account, region, bucket = scope['account'], scope['region'], scope['bucket']
    sts = session.client('sts', region_name=region)
    s3 = session.client('s3', region_name=region)
    ec2 = session.client('ec2', region_name=region)
    identity = sts.get_caller_identity()
    role = scope['role_arn'].rsplit('/', 1)[-1]
    if identity.get('Account') != account or not identity.get('Arn', '').startswith('arn:aws:sts::' + account + ':assumed-role/' + role + '/'):
        raise ValueError('Unexpected AWS identity')
    if any(getattr(client.meta, 'region_name', None) != region for client in (s3, ec2)):
        raise ValueError('Unexpected AWS region')
    expected_prefix = ('environments/' + environment + '/generations/' +
                       deployment_generation + '/generated-secrets/')
    if (store.bucket != protected_bucket or store.account_id != account or
            store.prefix != expected_prefix):
        raise ValueError('Secret store scope differs')
    key = 'shared/%s/base/terraform.tfstate' % config['shared_base']['id']
    response = s3.get_object(Bucket=bucket, Key=key, ExpectedBucketOwner=account)
    body = response['Body']
    try:
        raw = body.read(256 * 1024 * 1024 + 1)
        if len(raw) > 256 * 1024 * 1024:
            raise ValueError('Shared state exceeds size limit')
        state = json.loads(raw)
    finally:
        body.close()
    contract = state.get('outputs', {}).get('contract')
    if not isinstance(contract, dict) or contract.get('sensitive', False) is not False:
        raise ValueError('Shared state contract is sensitive or unavailable')
    # State omits sensitive=false; terraform output -json includes it explicitly.
    outputs = {'contract': dict(contract, sensitive=False)}
    del state, raw
    try:
        handoff = outputs['contract']['value']['resource_handoff']
        subnet = handoff['private_subnet_ids'][subnet_key]
        result = ec2.describe_subnets(SubnetIds=[subnet])['Subnets']
        if len(result) != 1 or result[0]['SubnetId'] != subnet or result[0]['VpcId'] != handoff['vpc_id'] or result[0]['State'] != 'available':
            raise ValueError('Subnet does not match shared state')
        zone = result[0]['AvailabilityZone']
    except (KeyError, TypeError, IndexError):
        raise ValueError('Shared state or subnet is unavailable') from None
    public, version = retained_public_key(store)
    document = machines.generate(environment, config, outputs, subnet_key, zone, public)
    machines.write_new(output_path, document)
    return version

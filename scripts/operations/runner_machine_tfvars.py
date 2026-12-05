"""Build runner-side machine inputs from a verified shared-base Terraform output.

The caller must verify the Terraform output's source, freshness, account and state,
including the selected subnet's actual availability zone, before calling this module.
This module validates the handoff's structure and bindings; it does not query AWS.
"""
import base64
import binascii
import json
import os
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
import kit_environments as ke
import kit_machines


def public_subnet_ids(config, handoff):
    """Extract the complete ordered public-subnet set from the verified shared-base handoff."""
    try:
        zones = config['network']['availability_zones']
        subnets = handoff['public_subnet_ids']
        private = handoff['private_subnet_ids']
        keys = [str(index) for index in range(len(zones))]
        if (not isinstance(zones, list) or not zones or not isinstance(subnets, dict) or not isinstance(private, dict) or
                set(subnets) != set(keys) or set(private) != set(keys)):
            raise ValueError()
        result = [subnets[key] for key in keys]
        if (len(set(result)) != len(result) or set(result) & set(private.values()) or
                any(not isinstance(subnet, str) or not re.fullmatch(r'subnet-(?:[0-9a-f]{8}|[0-9a-f]{17})', subnet) for subnet in result)):
            raise ValueError()
        return result
    except (KeyError, TypeError, ValueError):
        raise ValueError('Invalid shared-base public subnet handoff') from None


def _public_key(value):
    """Validate the OpenSSH wire encoding, not merely the public key prefix."""
    if not isinstance(value, str):
        raise ValueError('Invalid SSH public key')
    parts = value.strip().split(' ')
    if len(parts) not in (2, 3) or not all(parts) or '\n' in value.strip() or '\r' in value:
        raise ValueError('Invalid SSH public key')
    try:
        raw = base64.b64decode(parts[1], validate=True)
        offset = 0
        fields = []
        while offset < len(raw):
            if len(raw) - offset < 4:
                raise ValueError()
            size = struct.unpack('>I', raw[offset:offset + 4])[0]
            offset += 4
            if size == 0 or size > len(raw) - offset:
                raise ValueError()
            fields.append(raw[offset:offset + size])
            offset += size
        if parts[0] == 'ssh-ed25519':
            valid = len(fields) == 2 and fields[0] == b'ssh-ed25519' and len(fields[1]) == 32
        elif parts[0] == 'ssh-rsa':
            valid = (len(fields) == 3 and fields[0] == b'ssh-rsa' and
                     int.from_bytes(fields[1], 'big') >= 3 and int.from_bytes(fields[1], 'big') % 2 == 1 and
                     int.from_bytes(fields[2], 'big').bit_length() >= 2048)
        else:
            valid = False
        if not valid:
            raise ValueError()
    except (ValueError, binascii.Error, struct.error):
        raise ValueError('Invalid SSH public key') from None
    return value.strip()


def generate(environment, config, outputs, subnet_key, availability_zone, public_key):
    """Return the tfvars object; `outputs` is Terraform's output -json object.

    subnet_key selects the shared-base private subnet by its original network index.
    The caller provides its independently verified actual zone; both it and that
    index must agree with the configured network. No private key is accepted.
    """
    if not isinstance(config, dict) or not config or kit_machines.check(config):
        raise ValueError('Invalid machine configuration')
    ke.operation_scope(environment, config)
    ke.selected_public_applications(environment, config)  # Validate the allowlist without provisioning entry resources here.
    try:
        if not isinstance(subnet_key, str) or not re.fullmatch(r'0|[1-9][0-9]*', subnet_key):
            raise ValueError()
        if not isinstance(outputs, dict) or not isinstance(outputs.get('contract'), dict):
            raise ValueError()
        entry = outputs['contract']
        if entry.get('sensitive') is not False or not isinstance(entry.get('value'), dict):
            raise ValueError()
        contract = entry['value']
        base_id = config['shared_base']['id']
        handoff = contract['resource_handoff']
        if (contract['shared_base_id'] != base_id or handoff['shared_base_id'] != base_id or
                contract['state_key'] != 'shared/%s/base/terraform.tfstate' % base_id):
            raise ValueError()
        zones = config['network']['availability_zones']
        if not isinstance(availability_zone, str) or zones[int(subnet_key)] != availability_zone:
            raise ValueError()
        subnet = handoff['private_subnet_ids'][subnet_key]
        vpc = handoff['vpc_id']
        if (not isinstance(subnet, str) or not re.fullmatch(r'subnet-(?:[0-9a-f]{8}|[0-9a-f]{17})', subnet) or
                not isinstance(vpc, str) or not re.fullmatch(r'vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})', vpc)):
            raise ValueError()
        key = _public_key(public_key)
        foundation = kit_machines.foundation_inputs(config, vpc, subnet, availability_zone, key)
    except (KeyError, TypeError, IndexError, ValueError):
        raise ValueError('Invalid shared-base handoff, zone or public key') from None
    result = {'configuration': kit_machines.contract_configuration(environment, config), 'foundation': foundation}
    return result


def write_new(path, document):
    """Create a private runner file exclusively. Never overwrite an existing path."""
    data = (json.dumps(document, indent=2, sort_keys=True) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)

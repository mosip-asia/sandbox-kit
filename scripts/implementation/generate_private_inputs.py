#!/usr/bin/env python3
"""Write the private input files that are derived from sandbox-kit.config.json.

    terraform-configuration  one environment's contract configuration (bare, as terraform-configuration.json)
    bootstrap                bootstrap.tfvars.json for every registered environment
    shared-base              the shared-base tfvars (network design from the config's network section)

Values that the config cannot hold are supplied explicitly and checked: GitHub's numeric owner and repository
ids, the foundation VPC and subnet, and the shared-base network design. No secret is read or written. Files are
created with mode 0600, an existing file is never overwritten, and only the path and SHA-256 are printed.
"""
import argparse
import copy
import hashlib
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kit_environments as ke
import kit_machines

PRIVATE_KEY = re.compile(r'PRIVATE KEY|aws_secret_access_key|AKIA[0-9A-Z]{16}', re.I)


def terraform_configuration(env_id, config=None):
    return kit_machines.contract_configuration(env_id, config or ke.load())


def bootstrap(config, github_owner_id, github_repository_id, vpc_id=None, private_subnet_id=None, allow_mutations=True):
    if not (str(github_owner_id).isdigit() and str(github_repository_id).isdigit()):
        raise ValueError('github_owner_id and github_repository_id must be the verified numeric ids')
    result = {'aws_profile': ke.aws_profile(config), 'account_id': config['aws']['account_id'], 'region': config['aws']['region'],
              'bucket_name': config['aws']['state_bucket'], 'github_repository': config['github']['repository'],
              'github_branch': config['github']['branch'], 'environment_ids': list(config['environments']),
              'shared_base_id': config['shared_base']['id']}
    public_environments = [(env_id, env.get('public_access', {}).get('applications', []))
                           for env_id, env in config['environments'].items()
                           if env.get('public_access', {}).get('applications')]
    if public_environments:
        reference_id = next((env_id for env_id, env in config['environments'].items()
                             if env.get('profile') == 'rdi-reference'), None)
        if (len(public_environments) != 1 or public_environments[0][0] != reference_id or
                set(public_environments[0][1]) != {'register-id', 'iam'} or
                reference_id is None):
            raise ValueError('Bootstrap public-entry permissions require the sole registered RDI register-id and iam selection')
        result['enable_reference_public_entry_permissions'] = True
        result['enable_reference_public_entry_dns'] = True
    if vpc_id or private_subnet_id:
        if not (vpc_id and private_subnet_id):
            raise ValueError('Supply both the foundation VPC and the private subnet')
        result['foundation_permissions'] = {'vpc_id': vpc_id, 'private_subnet_id': private_subnet_id, 'allow_mutations': allow_mutations}
    result.update(github_owner_id=str(github_owner_id), github_repository_id=str(github_repository_id))
    return result


def network_inputs(config):
    """The shared base's access and egress inputs from the config's network section and AMI."""
    network = copy.deepcopy(config['network'])
    egress = network.pop('egress')
    # The shared-base variable names the public subnet by its string key; the config states a plain index.
    return dict({'ami_id': config['compute']['ami_id']}, **network), {'enabled': egress['enabled'], 'public_subnet_key': str(egress['public_subnet_index'])}


def shared_base(config, access_configuration=None, egress_configuration=None):
    if access_configuration is None:
        if 'network' not in config:
            raise ValueError('No network section in the config; supply an access configuration')
        access_configuration, egress_configuration = network_inputs(config)
    for name, value in (('access_configuration', access_configuration), ('egress_configuration', egress_configuration)):
        if value is not None and PRIVATE_KEY.search(json.dumps(value)):
            raise ValueError(name + ' must not hold secret material')
    result = {'shared_base_id': config['shared_base']['id'], 'aws_profile': ke.aws_profile(config),
              'account_id': config['aws']['account_id'], 'region': config['aws']['region'],
              'shared_vms': config['shared_base']['vms'], 'access_configuration': access_configuration}
    if egress_configuration is not None:
        result['egress_configuration'] = egress_configuration
    return result


def write(path, document):
    raw = (json.dumps(document, indent=2) + '\n').encode()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--output', type=Path, required=True, help='new file; refused if it exists')
    sub = parser.add_subparsers(dest='kind', required=True)
    sub.add_parser('terraform-configuration').add_argument('--environment', required=True)
    b = sub.add_parser('bootstrap')
    b.add_argument('--github-owner-id', required=True)
    b.add_argument('--github-repository-id', required=True)
    b.add_argument('--vpc-id')
    b.add_argument('--private-subnet-id')
    s = sub.add_parser('shared-base')
    s.add_argument('--access-configuration', type=Path, help='JSON: AMI, zones, CIDRs, VPN network, port, MTU (default: the config network section)')
    s.add_argument('--egress-configuration', type=Path, help='JSON: {"enabled": bool, "public_subnet_key": "0"}')
    args = parser.parse_args()
    config = ke.load(args.config)
    problems = ke.check(config)
    if problems:
        raise SystemExit(json.dumps({'problems': problems}, indent=1))
    if args.kind == 'terraform-configuration':
        document = terraform_configuration(args.environment, config)
    elif args.kind == 'bootstrap':
        document = bootstrap(config, args.github_owner_id, args.github_repository_id, args.vpc_id, args.private_subnet_id)
    else:
        egress = json.loads(args.egress_configuration.read_text()) if args.egress_configuration else None
        access = json.loads(args.access_configuration.read_text()) if args.access_configuration else None
        document = shared_base(config, access, egress)
    print(json.dumps({'kind': args.kind, 'output': str(args.output), 'sha256': write(args.output, document)}))


if __name__ == '__main__':
    main()

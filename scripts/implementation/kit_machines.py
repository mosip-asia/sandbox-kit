#!/usr/bin/env python3
"""Machine groups, environment-contract configuration and capacity for declared environments (D4, D9).

Every profile keeps terraform/profiles/<directory>/machines.json:
  - a reference profile lists fixed groups per size (instance_type and count in each group);
  - a selection profile lists groups once, each naming the sizes.json host it takes its
    instance type and count from ("node" or "support_host"), so sizes stay the one place
    where instance shapes are chosen.
terraform/profiles/instance-types.json gives vCPU and memory per instance type.

contract_configuration(env_id) builds the non-secret `configuration` object the
environment-contract module and the machines layer take, from sandbox-kit.config.json.
capacity() sums the vCPU of every declared environment plus the shared base against the
recorded quota, and says how many more environments of each selection size would fit.
Nothing here reads credentials or calls a cloud API.
"""
import argparse
import json
from pathlib import Path

from kit_environments import CONFIG, check as check_environments, environment, load
from profile_selection import PROFILES, registry, selection_profiles

INSTANCE_TYPES = PROFILES / 'instance-types.json'
HOSTS = ('node', 'support_host')
DISK_KEYS = {'size_gib', 'type', 'encrypted', 'retain_on_pause'}


def instance_types():
    return json.loads(INSTANCE_TYPES.read_text())['types']


def machines_path(profile):
    row = registry()['profiles'].get(profile)
    if row is None:
        raise ValueError('Unknown profile: %s' % profile)
    return PROFILES / row.get('directory', profile) / 'machines.json'


def load_machines(profile):
    machines = json.loads(machines_path(profile).read_text())
    if machines.get('profile') != profile:
        raise ValueError('Machines file belongs to another profile')
    return machines


def group(count, roles, instance_type, root_disk_gib, data_disks):
    return {'count': count, 'roles': sorted(roles), 'instance_type': instance_type,
            'root_disk_gib': root_disk_gib, 'data_disks': data_disks}


def environment_vms(profile, size_name):
    """The environment_vms map for one profile size."""
    machines = load_machines(profile)
    if profile not in selection_profiles():
        if size_name not in machines['sizes']:
            raise ValueError('Profile %s has no machine layout for size %s' % (profile, size_name))
        return {name: group(g['count'], g['roles'], g['instance_type'], g['root_disk_gib'], g['data_disks'])
                for name, g in machines['sizes'][size_name]['groups'].items()}
    from profile_sizes import load_sizes
    size = load_sizes(profile)['sizes'][size_name]
    return {name: group(size[g['host']].get('count', 1), g['roles'], size[g['host']]['instance_type'], g['root_disk_gib'], g['data_disks'])
            for name, g in machines['groups'].items()}


def vcpu(vms, types=None):
    types = types or instance_types()
    return sum(g['count'] * types[g['instance_type']]['vcpu'] for g in vms.values())


def check_machines(profile):
    """Problems in a profile's machines file and, for a selection profile, its agreement with sizes.json."""
    problems = []
    types = instance_types()
    machines = load_machines(profile)
    if machines.get('schema_version') != 1:
        problems.append('%s: schema_version must be 1' % profile)
    if profile in selection_profiles():
        from profile_sizes import load_sizes
        sizes = load_sizes(profile)['sizes']
        hosts = [g.get('host') for g in machines['groups'].values()]
        if sorted(hosts) != sorted(HOSTS):
            problems.append('%s: one group for each sizes.json host (%s)' % (profile, ', '.join(HOSTS)))
        for name, size in sizes.items():
            for host in HOSTS:
                shape = types.get(size[host]['instance_type'])
                if shape is None or (shape['vcpu'], shape['memory_gib']) != (size[host]['vcpu'], size[host]['memory_gib']):
                    problems.append('%s %s: %s vcpu and memory differ from instance-types.json' % (profile, name, host))
        layouts = {name: environment_vms(profile, name) for name in sizes}
    else:
        layouts = {name: environment_vms(profile, name) for name in machines['sizes']}
    for size_name, vms in layouts.items():
        for name, g in vms.items():
            if g['instance_type'] not in types:
                problems.append('%s %s %s: instance type %s is not in instance-types.json' % (profile, size_name, name, g['instance_type']))
            for disk, row in g['data_disks'].items():
                if set(row) != DISK_KEYS or row['type'] not in ('gp3', 'io2') or row['encrypted'] is not True:
                    problems.append('%s %s %s: data disk %s needs encrypted gp3 or io2 with size and retention' % (profile, size_name, name, disk))
    return problems


def contract_configuration(env_id, config=None):
    """The non-secret environment-contract configuration for a declared environment."""
    config = config or load()
    env = environment(env_id, config)
    from profile_selection import for_environment, kept_names
    configuration = {
        'environment_id': env['id'],
        'shared_base_id': config['shared_base']['id'],
        'profile': env['profile'],
        'dns_suffix': env['dns_suffix'],
        'tags': env['tags'],
        'environment_vms': environment_vms(env['profile'], env['size']),
        'shared_vms': config['shared_base']['vms'],
        'shared_inventory_complete': True,
        # Sizes reach the charts through the compiled release values, not the contract's workload settings.
        'workload_settings': {},
    }
    if env['profile'] in selection_profiles():
        configuration['capabilities'] = {'esignet': {'enabled': bool(kept_names(for_environment(env), 'esignet'))}}
    return configuration


def foundation_inputs(config, vpc_id, private_subnet_id, availability_zone, ssh_public_key):
    """The explicit foundation plan inputs. Only the shared-base outputs and the public key are supplied by the operator."""
    import re
    if not re.fullmatch(r'vpc-[0-9a-f]{8,17}', vpc_id) or not re.fullmatch(r'subnet-[0-9a-f]{8,17}', private_subnet_id):
        raise ValueError('vpc_id and private_subnet_id must be AWS ids')
    if not availability_zone.startswith(config['aws']['region']) or len(availability_zone) != len(config['aws']['region']) + 1:
        raise ValueError('availability_zone must be a zone of the configured region')
    key = ssh_public_key.strip()
    if '\n' in key or not re.fullmatch(r'ssh-(ed25519|rsa) [A-Za-z0-9+/=]+( \S+)?', key):
        raise ValueError('ssh_public_key must be a single OpenSSH public key line (never a private key)')
    return {'vpc_id': vpc_id, 'private_subnet_id': private_subnet_id, 'availability_zone': availability_zone,
            'vpn_cidr': config['access']['private_probe_ip'] + '/32', 'ssh_public_key': key}


def capacity(config=None):
    """vCPU of every declared environment plus the shared base, against the recorded quota (D9)."""
    config = config or load()
    types = instance_types()
    rows = {}
    for env_id in config['environments']:
        env = environment(env_id, config)
        rows[env_id] = {'profile': env['profile'], 'size': env['size'], 'status': env['status'],
                        'vcpu': vcpu(environment_vms(env['profile'], env['size']), types)}
    shared = vcpu(config['shared_base']['vms'], types)
    total = shared + sum(r['vcpu'] for r in rows.values())
    quota = config['capacity']['vcpu_quota']
    headroom = quota - total
    from profile_sizes import load_sizes
    more = {'%s/%s' % (profile, size): {'vcpu': vcpu(environment_vms(profile, size), types),
                                        'additional_that_fit': max(headroom, 0) // vcpu(environment_vms(profile, size), types)}
            for profile in selection_profiles() for size in load_sizes(profile)['sizes']}
    return {'quota_vcpu': quota, 'quota_basis': config['capacity']['basis'], 'shared_base_vcpu': shared,
            'environments': rows, 'total_vcpu': total, 'headroom_vcpu': headroom, 'fits': headroom >= 0,
            'more_environments': more}


def check(config=None):
    config = config or load()
    problems = check_environments(config)
    if problems:
        return problems
    for profile in registry()['profiles']:
        problems += check_machines(profile)
    if not problems:
        result = capacity(config)
        if not result['fits']:
            problems.append('declared environments need %d vCPU; the recorded quota is %d' % (result['total_vcpu'], result['quota_vcpu']))
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', type=Path, default=CONFIG)
    parser.add_argument('--environment', help='write the contract configuration for this declared environment')
    parser.add_argument('--output', type=Path, help='machines tfvars JSON ({"configuration": ...}); stdout when omitted')
    parser.add_argument('--vpc-id', help='foundation input from the shared base outputs; with the next three, adds "foundation"')
    parser.add_argument('--private-subnet-id')
    parser.add_argument('--availability-zone')
    parser.add_argument('--ssh-public-key-file', type=Path, help='file holding one OpenSSH public key line')
    args = parser.parse_args()
    config = load(args.config)
    problems = check(config)
    if problems:
        print(json.dumps({'problems': problems}, indent=1))
        raise SystemExit(1)
    if args.environment:
        document = {'configuration': contract_configuration(args.environment, config)}
        supplied = [args.vpc_id, args.private_subnet_id, args.availability_zone, args.ssh_public_key_file]
        if any(supplied):
            if not all(supplied):
                raise SystemExit('Supply all of --vpc-id, --private-subnet-id, --availability-zone and --ssh-public-key-file')
            document['foundation'] = foundation_inputs(config, args.vpc_id, args.private_subnet_id, args.availability_zone,
                                                       args.ssh_public_key_file.read_text())
        text = json.dumps(document, indent=2, sort_keys=True) + '\n'
        if args.output:
            args.output.touch(mode=0o600)
            args.output.write_text(text)
        else:
            print(text, end='')
        return
    print(json.dumps(capacity(config), indent=1))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Independent read-only inventory of what one environment owns in AWS.

It does not use Terraform state, the stage's own audit or any chain record: it asks AWS directly, by tag and by
name, for the environment's instances, volumes, key pairs, security groups, addresses and DNS records. The shared
base (the VPN host, the network) is expected and is reported separately, never counted as an environment survivor.
Exit status 1 means at least one environment-owned resource exists.
"""
import argparse
import datetime as dt
import re
import json
import subprocess
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import kit_environments as ke


def cli(region):
    def call(*args):
        result = subprocess.run(['aws', '--no-cli-pager', '--region', region, *args, '--output', 'json'],
                                capture_output=True, timeout=600)
        if result.returncode:
            raise RuntimeError('AWS read failed: ' + ' '.join(args[:2]))
        return json.loads(result.stdout or b'{}')
    return call


def inventory(environment, config, aws, binding=None, now=None, include_public_entry=False):
    names = ke.identifiers(environment, config)
    tag_filter = 'Name=tag:KitEnvironment,Values=' + environment
    owned, errors = {}, []

    def read(label, fn):
        try:
            owned[label] = fn()
        except Exception as error:
            errors.append(label + ': ' + str(error)[:200])
            owned[label] = None

    read('instances', lambda: sorted(
        i['InstanceId'] + ':' + i['State']['Name']
        for r in aws('ec2', 'describe-instances', '--filters', tag_filter)['Reservations'] for i in r['Instances']
        if i['State']['Name'] != 'terminated'))
    read('volumes', lambda: sorted(v['VolumeId'] for v in aws('ec2', 'describe-volumes', '--filters', tag_filter)['Volumes']))
    read('security_groups', lambda: sorted(g['GroupId'] for g in aws('ec2', 'describe-security-groups', '--filters', tag_filter)['SecurityGroups']))
    key_name = ke.foundation_key_name(environment)
    read('key_pairs', lambda: sorted(
        k['KeyName'] for k in aws('ec2', 'describe-key-pairs')['KeyPairs']
        if k['KeyName'] == key_name or {'Key': 'KitEnvironment', 'Value': environment} in (k.get('Tags') or [])))
    read('addresses', lambda: sorted(a.get('AllocationId', '?') for a in aws('ec2', 'describe-addresses', '--filters', tag_filter)['Addresses']))
    read('nat_gateways', lambda: sorted(n['NatGatewayId'] for n in aws(
        'ec2', 'describe-nat-gateways', '--filter', tag_filter, 'Name=state,Values=pending,available')['NatGateways']))
    zone = config.get('dns', {}).get('hosted_zone_id')
    domain = environment + '.' + config['dns']['dns_suffix']

    def dns():
        records = aws('route53', 'list-resource-record-sets', '--hosted-zone-id', zone,
                      '--start-record-name', domain, '--max-items', '50').get('ResourceRecordSets', [])
        # The names the machines layer manages: the apex and wildcard, plus `iam-observ.` and `rancher.` for the reference profile (kit_environments.dns_record_names, the
        # list Terraform derives too). The inventory used to look for only the first two, so a survivor of the others was never reported. A wildcard is returned by Route 53
        # with its escape (`\\052`). Anything else under the domain is not the machines layer's and stays uncounted.
        profile = config['environments'][environment]['profile']
        names = set()
        for name in ke.dns_record_names(environment, profile, domain):
            names.add(name + '.')
            names.add(name.replace('*', '\\052') + '.')
        return sorted(r['Name'] + ' ' + r['Type'] for r in records if r['Name'] in names)
    if zone:
        read('dns_records', dns)
    if include_public_entry:
        from public_entry_inventory import inspect
        candidates, public_errors = inspect(environment, config, aws)
        owned.update(candidates)
        errors.extend(public_errors)
    shared = None
    try:
        shared = sorted(i['InstanceId'] + ':' + i['State']['Name'] for r in aws(
            'ec2', 'describe-instances', '--filters', 'Name=tag:KitRole,Values=wireguard')['Reservations']
            for i in r['Instances'] if i['State']['Name'] != 'terminated')
    except Exception as error:
        errors.append('shared: ' + str(error)[:200])
    survivors = sum(len(v) for v in owned.values() if v)
    now = now or dt.datetime.now(dt.timezone.utc)
    return {'environment': environment, 'owned': owned, 'owned_count': survivors,
            'shared_base_instances': shared, 'errors': errors,
            # `complete` keeps its meaning (nothing left and nothing unread); `listing_complete` says only that every read worked.
            'complete': not errors and survivors == 0, 'listing_complete': not errors,
            'observed_at': now.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'binding': dict(binding or {})}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', help='recorded in the result so a later reader can tell which chain this inventory belongs to')
    parser.add_argument('--run-id', help='the Actions run id, recorded the same way')
    parser.add_argument('--include-public-entry', action='store_true', help='also inventory the draft public-entry resource candidates')
    args = parser.parse_args(argv)
    config = ke.load()
    if args.environment not in config['environments']:
        parser.error('Unregistered environment')
    binding = {}
    if args.chain_id:
        if not re.fullmatch(r'chain-[0-9]{6,20}', args.chain_id):
            parser.error('Invalid chain id')
        binding['chain_id'] = args.chain_id
    if args.run_id:
        if not re.fullmatch(r'[0-9]{6,20}', args.run_id):
            parser.error('Invalid run id')
        binding['run_id'] = args.run_id
    result = inventory(args.environment, config, cli(config['aws']['region']), binding, include_public_entry=args.include_public_entry)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())

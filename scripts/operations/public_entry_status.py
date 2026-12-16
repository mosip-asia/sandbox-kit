#!/usr/bin/env python3
"""Report whether the public entry of an environment that selects public access is published, closed, absent or partial. Read-only.

It reads the entry's network load balancer and ingress rules and the two application records in the registered public zone, and
prints one line (also added to the run summary). It changes nothing and fails soft: an unreadable state is reported as unknown.
"""
import hashlib
import os
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))


def entry_name(environment):
    return 'sbk-public-' + hashlib.sha256(environment.encode()).hexdigest()[:12]


def classify(load_balancer, records, domain, ingress=None, orphans=None):
    """`load_balancer` is the described entry load balancer or None; `records` the zone's record sets. Returns (state, detail)."""
    names = {'register.' + domain, 'iam.' + domain}
    aliases = {}
    conflicting = set()
    for record in records:
        name = str(record.get('Name', '')).lower().rstrip('.')
        if name in names:
            alias = record.get('AliasTarget') or {}
            if (record.get('Type') != 'A' or name in aliases or
                    (load_balancer is not None and (not load_balancer.get('CanonicalHostedZoneId') or
                     alias.get('HostedZoneId') != load_balancer['CanonicalHostedZoneId'] or alias.get('EvaluateTargetHealth') is not False))):
                conflicting.add(name)
            aliases[name] = alias.get('DNSName', '').lower().rstrip('.')
    if load_balancer is None:
        if aliases or orphans:
            return 'partial', 'public records or entry resources exist without the entry load balancer'
        if orphans is None:
            return 'unknown', 'entry resource inventory is incomplete'
        return 'absent', 'no entry load balancer, target group, security groups, public records or private zones'
    if not isinstance(ingress, list):
        return 'unknown', 'entry ingress could not be established'
    public = [rule for rule in ingress if rule.get('IpProtocol') == 'tcp' and rule.get('FromPort') == 443 and
              rule.get('ToPort') == 443 and rule.get('CidrIpv4') == '0.0.0.0/0' and
              not rule.get('CidrIpv6') and not rule.get('PrefixListId') and not rule.get('ReferencedGroupInfo')]
    target = str(load_balancer.get('DNSName', '')).lower().rstrip('.')
    pointing = {name for name, alias in aliases.items() if alias == target}
    if not aliases and not ingress and orphans:
        return 'partial', 'private DNS zones remain after public entry was closed'
    if not aliases and not ingress:
        return 'closed', 'the entry has no public records or ingress rules'
    if target and pointing == names and not conflicting and len(ingress) == len(public) == 1:
        return 'published', 'DNS and public HTTPS ingress are present; application health not checked'
    return 'partial', 'DNS aliases and ingress do not match a closed or published entry'


def read(environment, domain, zone_id, region, session=None):
    if session is None:
        import boto3
        session = boto3.Session()
    elb = session.client('elbv2', region_name=region)
    try:
        found = elb.describe_load_balancers(Names=[entry_name(environment)])['LoadBalancers']
    except elb.exceptions.LoadBalancerNotFoundException:
        found = []
    route53 = session.client('route53')
    records = []
    for page in route53.get_paginator('list_resource_record_sets').paginate(HostedZoneId=zone_id):
        records.extend(page['ResourceRecordSets'])
    private_names = {domain, 'iam.' + domain, 'register.' + domain}
    private_zones = []
    for page in route53.get_paginator('list_hosted_zones').paginate():
        for zone in page['HostedZones']:
            if zone.get('Config', {}).get('PrivateZone') is True and str(zone.get('Name', '')).lower().rstrip('.') in private_names:
                private_zones.append(zone['Name'])
    balancer = found[0] if found else None
    ingress = None
    orphans = bool(private_zones)
    if balancer is not None:
        groups = balancer.get('SecurityGroups')
        if not isinstance(groups, list) or len(groups) != 1:
            raise ValueError('Entry load balancer security group is ambiguous')
        ec2 = session.client('ec2', region_name=region)
        ingress = []
        for page in ec2.get_paginator('describe_security_group_rules').paginate(Filters=[{'Name': 'group-id', 'Values': groups}]):
            for rule in page['SecurityGroupRules']:
                if type(rule.get('IsEgress')) is not bool:
                    raise ValueError('Entry security group rule direction is unavailable')
                if not rule['IsEgress']:
                    ingress.append(rule)
    else:
        try:
            targets = elb.describe_target_groups(Names=[entry_name(environment)])['TargetGroups']
        except elb.exceptions.TargetGroupNotFoundException:
            targets = []
        ec2 = session.client('ec2', region_name=region)
        groups = []
        for page in ec2.get_paginator('describe_security_groups').paginate(Filters=[
                {'Name': 'tag:KitEnvironment', 'Values': [environment]},
                {'Name': 'tag:Name', 'Values': [entry_name(environment) + '-entry', entry_name(environment) + '-target']} ]):
            groups.extend(page['SecurityGroups'])
        orphans = bool(targets or groups or private_zones)
    return balancer, records, ingress, orphans


def main():
    import kit_environments as ke
    environment = os.environ['KIT_ENVIRONMENT']
    config = ke.load()
    registered = ke.environment(environment, config)
    if set(ke.selected_public_applications(environment, config)) != {'register-id', 'iam'}:
        line = '- Public entry: **not configured**'
    else:
        try:
            balancer, records, ingress, orphans = read(environment, registered['domain'], config['dns']['hosted_zone_id'], config['aws']['region'])
            state, detail = classify(balancer, records, registered['domain'], ingress, orphans)
            line = '- Public entry: **%s** (%s)' % (state, detail)
        except Exception as error:     # a read problem is reported by class only; nothing here may block the status
            line = '- Public entry: **unknown** (%s)' % type(error).__name__
    print(line)
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as stream:
            stream.write(line + '\n')


if __name__ == '__main__':
    main()

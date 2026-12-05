"""Read-only candidate inventory for the draft public entry.

This does not authorize deletion. Exact-name DNS records are candidates, not
proof of ownership; missing permissions or ambiguous tags make the result
incomplete. The normal lifecycle does not call this helper yet.
"""
import hashlib


def inspect(environment, config, aws):
    env = config['environments'][environment]
    suffix = env.get('dns_suffix', config['dns']['dns_suffix'])
    domain = environment + '.' + suffix
    name = 'sbk-public-' + hashlib.sha256(environment.encode()).hexdigest()[:12]
    hosts = {'register.' + domain, 'iam.' + domain}
    expected = {'KitEnvironment': environment, 'ManagedBy': 'mosip-sandbox-kit',
                'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': environment + '-sandbox-kit'}
    found = {'public_entry_load_balancers': [], 'public_entry_target_groups': [],
             'public_entry_private_zones': [], 'public_entry_dns_candidates': []}
    errors = []

    def safe(label, operation):
        try:
            operation()
        except Exception:
            # Provider errors can contain account identifiers or ARNs: record
            # only the failed read category, never the error body.
            found[label] = None
            errors.append(label + ': read or ownership verification failed')

    def verified_tags(tags):
        values = {row['Key']: row['Value'] for row in tags}
        if any(values.get(key) != value for key, value in expected.items()):
            raise ValueError('candidate ownership differs')

    def elb(resource_type, response_key, name_key, arn_key, destination):
        response = aws('elbv2', 'describe-' + resource_type)
        rows = [row for row in response[response_key] if row[name_key] == name]
        for row in rows:
            arn = row[arn_key]
            details = aws('elbv2', 'describe-tags', '--resource-arns', arn)['TagDescriptions']
            if len(details) != 1 or details[0]['ResourceArn'] != arn:
                raise ValueError('candidate tags unavailable')
            verified_tags(details[0]['Tags'])
            found[destination].append(arn)
        found[destination].sort()

    safe('public_entry_load_balancers', lambda: elb('load-balancers', 'LoadBalancers', 'LoadBalancerName', 'LoadBalancerArn',
                                                    'public_entry_load_balancers'))
    safe('public_entry_target_groups', lambda: elb('target-groups', 'TargetGroups', 'TargetGroupName', 'TargetGroupArn',
                                                   'public_entry_target_groups'))

    def private_zones():
        zones = aws('route53', 'list-hosted-zones')['HostedZones']
        for zone in zones:
            zone_name = zone['Name'].lower().rstrip('.')
            # The earlier DNS implementation used the whole environment domain.
            # Include it as a candidate so cleanup cannot overlook that zone.
            if zone.get('Config', {}).get('PrivateZone') is not True or zone_name not in hosts | {domain}:
                continue
            zone_id = zone['Id'].rsplit('/', 1)[-1]
            detail = aws('route53', 'list-tags-for-resource', '--resource-type', 'hostedzone', '--resource-id', zone_id)
            if detail['ResourceTagSet']['ResourceId'] != zone_id or detail['ResourceTagSet']['ResourceType'] != 'hostedzone':
                raise ValueError('candidate zone tags unavailable')
            verified_tags(detail['ResourceTagSet']['Tags'])
            found['public_entry_private_zones'].append(zone_id + ':' + zone_name)
        found['public_entry_private_zones'].sort()

    def public_dns():
        zone = config.get('dns', {}).get('hosted_zone_id')
        if not zone:
            raise ValueError('public DNS zone unavailable')
        records = aws('route53', 'list-resource-record-sets', '--hosted-zone-id', zone)['ResourceRecordSets']
        found['public_entry_dns_candidates'] = sorted(
            row['Name'].lower().rstrip('.') + ' ' + row['Type'] for row in records
            if row['Name'].lower().rstrip('.') in hosts)

    safe('public_entry_private_zones', private_zones)
    safe('public_entry_dns_candidates', public_dns)
    return found, errors

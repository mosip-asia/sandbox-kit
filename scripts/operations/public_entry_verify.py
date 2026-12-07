"""Check a read-only AWS snapshot of a prepared, unpublished public entry.

This verifier does not fetch data, authorize changes, inspect the host listener,
verify application routing, or prove VPN DNS. A caller must bind the snapshot
to its reviewed account, region, time and resource IDs before using it.
"""
import hashlib
import http.client
import ipaddress
import re
from public_entry_plan import kit_profile
import socket
import ssl
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import ROLE_PREFIX


def _tags(rows):
    if not isinstance(rows, list):
        raise ValueError('Resource tags are unavailable')
    tags = {row['Key']: row['Value'] for row in rows}
    if len(tags) != len(rows):
        raise ValueError('Resource tags are ambiguous')
    return tags


def _rule(rule, port, *, cidr=None, source_group=None):
    ranges = rule.get('IpRanges') or []
    groups = rule.get('UserIdGroupPairs') or []
    return (rule.get('IpProtocol') == 'tcp' and rule.get('FromPort') == port and rule.get('ToPort') == port and
            not rule.get('Ipv6Ranges') and not rule.get('PrefixListIds') and
            ([row.get('CidrIp') for row in ranges] == ([cidr] if cidr else [])) and
            ([row.get('GroupId') for row in groups] == ([source_group] if source_group else [])))


def observe_prepared(scope, aws):
    """Collect one read-only snapshot through the registered environment role.

    `aws` must be a region-bound, automatically paginating CLI or API adapter.
    The snapshot is returned to the caller and is not printed or persisted.
    """
    try:
        env, account = scope['environment'], scope['account']
        role = ROLE_PREFIX + '-env-' + env
        identity = aws('sts', 'get-caller-identity')
        if (identity.get('Account') != account or
                not str(identity.get('Arn', '')).startswith('arn:aws:sts:' + ':' + account + ':assumed-role/' + role + '/')):
            raise ValueError()

        def read(service, action, *args):
            result = aws(service, action, *args)
            if not isinstance(result, dict) or result.get('NextToken') or result.get('NextMarker') or result.get('IsTruncated') is True:
                raise ValueError()
            return result

        def one(rows):
            if not isinstance(rows, list) or len(rows) != 1:
                raise ValueError()
            return rows[0]

        def elb_tags(arn):
            row = one(read('elbv2', 'describe-tags', '--resource-arns', arn)['TagDescriptions'])
            if row.get('ResourceArn') != arn:
                raise ValueError()
            return row['Tags']

        lb_arn, target_arn = scope['load_balancer_arn'], scope['target_group_arn']
        lb = one(read('elbv2', 'describe-load-balancers', '--load-balancer-arns', lb_arn)['LoadBalancers'])
        target = one(read('elbv2', 'describe-target-groups', '--target-group-arns', target_arn)['TargetGroups'])
        sg_ids = [scope['entry_security_group_id'], scope['target_security_group_id']]
        instances = read('ec2', 'describe-instances', '--instance-ids', *scope['host_ids'])['Reservations']
        public_zone_id = scope['public_zone_id']
        public_zone = read('route53', 'get-hosted-zone', '--id', public_zone_id)['HostedZone']
        zone_name = public_zone['Name'].lower().rstrip('.')
        if (str(public_zone.get('Id', '')).rsplit('/', 1)[-1] != public_zone_id or
                public_zone.get('Config', {}).get('PrivateZone') is not False or
                not (scope['domain'] == zone_name or scope['domain'].endswith('.' + zone_name))):
            raise ValueError()
        return {
            'load_balancer': lb, 'load_balancer_tags': elb_tags(lb_arn),
            'load_balancer_attributes': read('elbv2', 'describe-load-balancer-attributes', '--load-balancer-arn', lb_arn)['Attributes'],
            'listeners': read('elbv2', 'describe-listeners', '--load-balancer-arn', lb_arn)['Listeners'],
            'target_group': target, 'target_group_tags': elb_tags(target_arn),
            'target_health': read('elbv2', 'describe-target-health', '--target-group-arn', target_arn)['TargetHealthDescriptions'],
            'security_groups': read('ec2', 'describe-security-groups', '--group-ids', *sg_ids)['SecurityGroups'],
            'entry_network_interfaces': read('ec2', 'describe-network-interfaces', '--filters', 'Name=group-id,Values=' + sg_ids[0])['NetworkInterfaces'],
            'target_network_interfaces': read('ec2', 'describe-network-interfaces', '--filters', 'Name=group-id,Values=' + sg_ids[1])['NetworkInterfaces'],
            'instances': [instance for reservation in instances for instance in reservation['Instances']],
            'public_zone_id': public_zone_id,
            'public_records': read('route53', 'list-resource-record-sets', '--hosted-zone-id', public_zone_id)['ResourceRecordSets'],
        }
    except Exception:
        # AWS errors can contain sensitive identifiers and request details.
        raise ValueError('Unable to collect the reviewed public-entry snapshot') from None


def verify_prepared(snapshot, scope):
    """Refuse a prepared entry whose AWS resources or private DNS differ from scope."""
    try:
        env, domain, vpc = scope['environment'], scope['domain'], scope['vpc_id']
        support, support_ip = scope['support_id'], scope['support_ip']
        entry_sg, target_sg = scope['entry_security_group_id'], scope['target_security_group_id']
        lb_arn, target_arn = scope['load_balancer_arn'], scope['target_group_arn']
        subnets, host_ids = scope['public_subnet_ids'], scope['host_ids']
        account, region = scope['account'], scope['region']
        if (not isinstance(env, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', env) or
                not isinstance(domain, str) or not domain.startswith(env + '.') or len(domain) > 240 or
                not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in domain.split('.')) or
                not isinstance(vpc, str) or not re.fullmatch(r'vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})', vpc) or
                not isinstance(support, str) or not re.fullmatch(r'i-(?:[0-9a-f]{8}|[0-9a-f]{17})', support) or
                not all(isinstance(value, str) and re.fullmatch(r'sg-(?:[0-9a-f]{8}|[0-9a-f]{17})', value) for value in (entry_sg, target_sg)) or
                entry_sg == target_sg or not isinstance(subnets, list) or not subnets or len(subnets) != len(set(subnets)) or
                any(not isinstance(value, str) or not re.fullmatch(r'subnet-(?:[0-9a-f]{8}|[0-9a-f]{17})', value) for value in subnets) or
                not isinstance(host_ids, list) or not host_ids or len(host_ids) != len(set(host_ids)) or support not in host_ids or
                any(not isinstance(value, str) or not re.fullmatch(r'i-(?:[0-9a-f]{8}|[0-9a-f]{17})', value) for value in host_ids) or
                not isinstance(scope['shared_base'], str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', scope['shared_base']) or
                not isinstance(account, str) or not re.fullmatch(r'[0-9]{12}', account) or
                not isinstance(region, str) or not re.fullmatch(r'[a-z]{2}-[a-z-]+-[0-9]', region) or
                not isinstance(scope['public_zone_id'], str) or not re.fullmatch(r'Z[A-Z0-9]{8,31}', scope['public_zone_id'])):
            raise ValueError()
        address = ipaddress.ip_address(support_ip)
        if address.version != 4 or not any(address in ipaddress.ip_network(block) for block in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
            raise ValueError()
        owner = {'KitEnvironment': env, 'KitSharedBase': scope['shared_base'], 'KitProfile': kit_profile(env),
                 'ManagedBy': 'mosip-sandbox-kit', 'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': env + '-sandbox-kit'}

        def owned(rows):
            tags = _tags(rows)
            return all(tags.get(key) == value for key, value in owner.items())

        lb = snapshot['load_balancer']
        name = 'sbk-public-' + hashlib.sha256(env.encode()).hexdigest()[:12]
        prefix = 'arn:aws:elasticloadbalancing:%s:%s:' % (region, account)
        if (not isinstance(lb_arn, str) or not re.fullmatch(re.escape(prefix + 'loadbalancer/net/' + name + '/') + r'[0-9a-f]{16}', lb_arn) or
                not isinstance(target_arn, str) or not re.fullmatch(re.escape(prefix + 'targetgroup/' + name + '/') + r'[0-9a-f]{16}', target_arn)):
            raise ValueError()
        if (lb.get('LoadBalancerArn') != lb_arn or lb.get('LoadBalancerName') != name or lb.get('VpcId') != vpc or
                lb.get('Type') != 'network' or lb.get('Scheme') != 'internet-facing' or lb.get('IpAddressType') != 'ipv4' or
                lb.get('State', {}).get('Code') != 'active' or lb.get('SecurityGroups') != [entry_sg] or
                {item['SubnetId'] for item in lb.get('AvailabilityZones', [])} != set(subnets) or not owned(snapshot['load_balancer_tags'])):
            raise ValueError()
        attrs = {row['Key']: row['Value'] for row in snapshot['load_balancer_attributes']}
        if attrs.get('load_balancing.cross_zone.enabled') != 'true' or attrs.get('deletion_protection.enabled') != 'false':
            raise ValueError()
        listeners = snapshot['listeners']
        if len(listeners) != 1 or listeners[0].get('LoadBalancerArn') != lb_arn or listeners[0].get('Protocol') != 'TCP' or listeners[0].get('Port') != 443:
            raise ValueError()
        actions = listeners[0].get('DefaultActions') or []
        if len(actions) != 1 or actions[0].get('Type') != 'forward' or actions[0].get('TargetGroupArn') != target_arn:
            raise ValueError()
        forward = actions[0].get('ForwardConfig')
        if forward and (len(forward.get('TargetGroups') or []) != 1 or forward['TargetGroups'][0].get('TargetGroupArn') != target_arn):
            raise ValueError()
        tg = snapshot['target_group']
        if (tg.get('TargetGroupArn') != target_arn or tg.get('TargetGroupName') != name or tg.get('VpcId') != vpc or
                tg.get('TargetType') != 'instance' or tg.get('Protocol') != 'TCP' or tg.get('Port') != 8443 or
                tg.get('HealthCheckEnabled') is not True or tg.get('HealthCheckProtocol') != 'TCP' or
                tg.get('HealthCheckPort') != 'traffic-port' or not owned(snapshot['target_group_tags'])):
            raise ValueError()
        health = snapshot['target_health']
        if (len(health) != 1 or health[0].get('Target', {}).get('Id') != support or
                health[0].get('Target', {}).get('Port') != 8443 or health[0].get('TargetHealth', {}).get('State') != 'healthy'):
            raise ValueError()
        groups = snapshot['security_groups']
        if len(groups) != 2 or {group['GroupId'] for group in groups} != {entry_sg, target_sg}:
            raise ValueError()
        groups = {group['GroupId']: group for group in groups}
        if any(group.get('VpcId') != vpc or not owned(group.get('Tags')) for group in groups.values()):
            raise ValueError()
        entry, target = groups[entry_sg], groups[target_sg]
        if (entry.get('GroupName') != name + '-entry' or target.get('GroupName') != name + '-target' or
                entry.get('IpPermissions') or len(entry.get('IpPermissionsEgress') or []) != 1 or
                not _rule(entry['IpPermissionsEgress'][0], 8443, cidr=support_ip + '/32') or
                target.get('IpPermissionsEgress') or len(target.get('IpPermissions') or []) != 1 or
                not _rule(target['IpPermissions'][0], 8443, source_group=entry_sg)):
            raise ValueError()
        entry_interfaces = snapshot['entry_network_interfaces']
        lb_path = lb_arn.split('loadbalancer/', 1)[1]
        if (len(entry_interfaces) != len(subnets) or {item['SubnetId'] for item in entry_interfaces} != set(subnets) or
                any(item.get('VpcId') != vpc or item.get('InterfaceType') != 'network_load_balancer' or
                    item.get('Status') != 'in-use' or lb_path not in item.get('Description', '') or
                    {group['GroupId'] for group in item.get('Groups', [])} != {entry_sg} for item in entry_interfaces)):
            raise ValueError()
        target_interfaces = snapshot['target_network_interfaces']
        if (len(target_interfaces) != 1 or target_interfaces[0].get('VpcId') != vpc or target_interfaces[0].get('Status') != 'in-use' or
                target_interfaces[0].get('PrivateIpAddress') != support_ip or
                target_interfaces[0].get('Attachment', {}).get('InstanceId') != support or
                target_sg not in {group['GroupId'] for group in target_interfaces[0].get('Groups', [])}):
            raise ValueError()
        baseline = scope.get('support_security_group_ids')
        if baseline is not None and {group['GroupId'] for group in target_interfaces[0].get('Groups', [])} != set(baseline) | {target_sg}:
            raise ValueError()
        instances = snapshot['instances']
        if len(instances) != len(host_ids) or {row['InstanceId'] for row in instances} != set(host_ids):
            raise ValueError()
        addresses = set()
        for instance in instances:
            groups_attached = {group['GroupId'] for group in instance.get('SecurityGroups', [])}
            ip = ipaddress.ip_address(instance.get('PrivateIpAddress'))
            if (instance.get('VpcId') != vpc or instance.get('State', {}).get('Name') != 'running' or instance.get('PublicIpAddress') or
                    ip.version != 4 or not any(ip in ipaddress.ip_network(block) for block in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')) or ip in addresses or
                    not owned(instance.get('Tags')) or entry_sg in groups_attached or
                    ((target_sg in groups_attached) != (instance['InstanceId'] == support)) or
                    (instance['InstanceId'] == support and instance.get('PrivateIpAddress') != support_ip)):
                raise ValueError()
            addresses.add(ip)
        expected_hosts = {'iam.' + domain, 'register.' + domain}
        if (snapshot['public_zone_id'] != scope['public_zone_id'] or
                any(row.get('Name', '').lower().rstrip('.') in expected_hosts for row in snapshot['public_records'])):
            raise ValueError()
        return {'prepared_entry_verified': True, 'public_ingress': False, 'public_dns': False, 'apply_authorized': False}
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        raise ValueError('Prepared public entry differs from the reviewed AWS scope') from None


def verify_private_client(domain, support_ip, *, resolve=socket.getaddrinfo, request=None):
    """Verify this VPN client's normal DNS and the protected HTTPS entry."""
    ip = ipaddress.IPv4Address(support_ip)
    if not any(ip in ipaddress.IPv4Network(network) for network in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError('Expected an RFC1918 support address')
    if not re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+', domain):
        raise ValueError('Invalid private entry domain')
    request = request or _private_https_status
    checks = (
        ('register.' + domain, (('/', (200,)), ('/health', (200,)), ('/ready', (200,)),
                                ('/api/login/start', (302,)),
                                ('/models/ssd_mobilenetv1_model-weights_manifest.json', (200,)))),
        ('iam.' + domain, (('/auth/admin/master/console/', (200, 302, 303, 307, 308)),)),
    )
    for hostname, paths in checks:
        addresses = {row[4][0] for row in resolve(hostname, 443, type=socket.SOCK_STREAM)}
        if addresses != {support_ip}:
            raise ValueError('VPN client DNS does not resolve the reviewed private entry')
        for path, accepted in paths:
            if request(hostname, support_ip, path) not in accepted:
                raise ValueError('VPN client HTTPS check did not reach the reviewed private entry')
    return {'private_dns_verified': True, 'private_https_verified': True}


def _private_https_status(hostname, support_ip, path):
    # Connect to the verified address directly, retaining certificate and SNI
    # validation for the original hostname and avoiding a second DNS lookup.
    context = ssl.create_default_context()
    with socket.create_connection((support_ip, 443), timeout=10) as connection:
        with context.wrap_socket(connection, server_hostname=hostname) as tls:
            tls.sendall(f'GET {path} HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n'.encode('ascii'))
            response = http.client.HTTPResponse(tls)
            try:
                response.begin()
                return response.status
            finally:
                response.close()


def verify_listener_dump(dump, expected, port=8443):
    """Check a live `nginx -T` dump against the reviewed rendering of the isolated public listener.

    The dump must contain exactly one copy of the reviewed server blocks (the rejecting default server and the named
    hosts, which also proves the reviewed route helper produced them), no other listener on the isolated port, and
    still a listener on the private port 443. `nginx -T` fails on an invalid configuration, so a dump also means the
    configuration tests clean. Whitespace is ignored.
    """
    if not isinstance(dump, str) or not isinstance(expected, str) or not expected.strip():
        raise ValueError('The reviewed public listener rendering is unavailable')

    def flat(text):
        return re.sub(r'\s+', ' ', text).strip()

    live, wanted = flat(dump), flat(expected)
    if live.count(wanted) != 1:
        raise ValueError('The live NGINX configuration does not contain exactly the reviewed public listener')
    rest = live.replace(wanted, '')
    if re.search(r'\blisten\b[^;]*\b%d\b' % port, rest):
        raise ValueError('Another NGINX listener uses the isolated public port')
    if not re.search(r'\blisten\b[^;]*(?<![\d.])443\b', rest):
        raise ValueError('The private NGINX listener on 443 is missing')
    return {'public_listener_exact': True, 'private_listener_present': True,
            'private_configuration_sha256': hashlib.sha256(rest.encode()).hexdigest()}

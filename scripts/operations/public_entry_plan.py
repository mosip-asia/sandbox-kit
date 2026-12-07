"""Validate the public-entry portion of a retained-environment preparation plan.

This is not an apply authorization. A caller must also bind source and plan
bytes, validate the existing foundation changes, verify live ownership and
network, and prove the listener and VPN DNS are ready before publishing.
"""
import copy
import hashlib
import ipaddress
import re
import sys
from pathlib import Path


def kit_profile(environment):
    """The registered profile name that the entry's owner tag carries for this environment."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts/implementation'))
    from kit_environments import environment as registered
    try:
        return registered(environment)['profile']
    except (ValueError, KeyError):
        return 'rdi-reference'     # an environment that is not declared cannot match a live owner tag of another profile; the later ownership checks refuse it


PREFIX = 'module.public_entry.'
PREPARE_ADDRESSES = frozenset({
    'aws_lb.entry[0]', 'aws_lb_listener.https[0]', 'aws_lb_target_group.entry[0]',
    'aws_lb_target_group_attachment.support[0]', 'aws_security_group.entry[0]', 'aws_security_group.target[0]',
    'aws_vpc_security_group_egress_rule.entry_to_support[0]', 'aws_vpc_security_group_ingress_rule.support_from_entry[0]',
    'terraform_data.scope[0]', 'terraform_data.target_scope[0]',
})

SMOKE_INGRESS = 'aws_vpc_security_group_ingress_rule.entry_https[0]'
SMOKE_ADDRESSES = frozenset({
    'aws_lb.entry[0]', 'aws_lb_listener.https[0]', 'aws_lb_target_group.entry[0]',
    'aws_security_group.entry[0]', SMOKE_INGRESS, 'terraform_data.scope[0]',
})


def _unknown(value):
    return value is True or (isinstance(value, list) and bool(value) and all(_unknown(item) for item in value))


def _contains_unknown(value):
    if value is True:
        return True
    if isinstance(value, dict):
        return any(_contains_unknown(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_unknown(item) for item in value)
    return False


def _lists_only(inline, port, *, cidrs=(), groups=()):
    """Refresh copies a standalone rule into its group's inline list; accept nothing, or exactly that one rule."""
    if not inline:
        return True
    if len(inline) != 1:
        return False
    rule = inline[0]
    return (rule.get('protocol') == 'tcp' and rule.get('from_port') == port and rule.get('to_port') == port and
            list(rule.get('cidr_blocks') or []) == list(cidrs) and list(rule.get('security_groups') or []) == list(groups) and
            not rule.get('ipv6_cidr_blocks') and not rule.get('prefix_list_ids') and not rule.get('self'))


def validate_prepare(plan, environment, domain, vpc_id, subnet_ids, support_id, support_ip, shared_base, *, smoke_source_cidr=None, public_zone_id=None, support_security_group_ids=None, published_ingress=False):
    """Check exact public resources for a closed, unpublished entry on an existing support host."""
    if smoke_source_cidr is not None:
        return validate_smoke_prepare(plan, environment=environment, domain=domain, vpc_id=vpc_id,
                                      subnet_ids=subnet_ids, shared_base=shared_base,
                                      smoke_source_cidr=smoke_source_cidr, public_zone_id=public_zone_id)
    if (not isinstance(plan, dict) or plan.get('errored') or plan.get('complete') is False or
            not isinstance(plan.get('resource_changes'), list)):
        raise ValueError('Incomplete public-entry plan')
    if (not isinstance(environment, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', environment) or
            not isinstance(domain, str) or not domain.startswith(environment + '.') or
            len(domain) > 240 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in domain.split('.')) or
            not isinstance(vpc_id, str) or not re.fullmatch(r'vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})', vpc_id) or
            not isinstance(support_id, str) or not re.fullmatch(r'i-(?:[0-9a-f]{8}|[0-9a-f]{17})', support_id) or
            not isinstance(subnet_ids, list) or not subnet_ids or
            any(not isinstance(s, str) or not re.fullmatch(r'subnet-(?:[0-9a-f]{8}|[0-9a-f]{17})', s) for s in subnet_ids) or
            len(set(subnet_ids)) != len(subnet_ids) or not isinstance(support_ip, str) or
            not isinstance(shared_base, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', shared_base)):
        raise ValueError('Invalid public-entry review scope')
    try:
        ip = ipaddress.ip_address(support_ip)
        if ip.version != 4 or not any(ip in ipaddress.ip_network(cidr) for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
            raise ValueError()
    except ValueError:
        raise ValueError('Invalid public-entry support address') from None
    changes = [row for row in plan['resource_changes'] if isinstance(row, dict) and row.get('mode') == 'managed' and
               str(row.get('address', '')).startswith(PREFIX)]
    addresses = [row['address'][len(PREFIX):] for row in changes]
    if smoke_source_cidr is not None:
        try:
            source = ipaddress.IPv4Network(smoke_source_cidr)
            if source.prefixlen != 32 or not source.network_address.is_global or source.network_address.is_multicast:
                raise ValueError()
        except (TypeError, ValueError):
            raise ValueError('Smoke entry requires one public IPv4 source') from None
        _require_unrelated_noops(plan)
    expected_addresses = PREPARE_ADDRESSES if smoke_source_cidr is None else SMOKE_ADDRESSES
    if len(addresses) != len(set(addresses)) or set(addresses) != expected_addresses:
        raise ValueError('Public-entry preparation has unexpected or missing resource owners')
    rows = {row['address'][len(PREFIX):]: row for row in changes}
    for address, row in rows.items():
        if (row.get('type') != address.split('.', 1)[0] or row.get('change', {}).get('actions') != ['create'] or
                row['change'].get('before') is not None or not isinstance(row['change'].get('after'), dict)):
            raise ValueError('Public-entry preparation contains an unexpected type or action')

    def value(address):
        return rows[address]['change']['after']

    def check(condition):
        if not condition:
            raise ValueError('Public-entry preparation differs from the closed reviewed scope')

    def link(child_address, field, owner_address, owner_field):
        child, owner = rows[child_address]['change'], rows[owner_address]['change']
        expected = owner['after'].get(owner_field)
        if expected:
            check(child['after'].get(field) == expected)
        else:
            check(child['after'].get(field) is None and _unknown(owner.get('after_unknown', {}).get(owner_field)) and
                  _unknown(child.get('after_unknown', {}).get(field)))

    required_tags = {'KitEnvironment': environment, 'KitSharedBase': shared_base, 'KitProfile': kit_profile(environment),
                     'ManagedBy': 'mosip-sandbox-kit', 'created-by-sandbox-kit': 'true',
                     'sandbox-kit-environment': environment + '-sandbox-kit'}
    tagged = ('aws_lb.entry[0]', 'aws_lb_target_group.entry[0]', 'aws_security_group.entry[0]',
              'aws_security_group.target[0]', 'aws_vpc_security_group_egress_rule.entry_to_support[0]',
              'aws_vpc_security_group_ingress_rule.support_from_entry[0]')
    if smoke_source_cidr is not None:
        tagged = tuple(address for address in tagged if address in SMOKE_ADDRESSES) + (SMOKE_INGRESS,)
    for address in tagged:
        tags = value(address).get('tags') or {}
        check(all(tags.get(key) == expected for key, expected in required_tags.items()))

    name = 'sbk-public-' + hashlib.sha256(environment.encode()).hexdigest()[:12]
    lb = value('aws_lb.entry[0]')
    check(lb.get('name') == name and lb.get('internal') is False and lb.get('load_balancer_type') == 'network' and
          lb.get('ip_address_type') == 'ipv4' and lb.get('enable_cross_zone_load_balancing') is True and
          lb.get('enable_deletion_protection') is False and set(lb.get('subnets') or []) == set(subnet_ids))
    target = value('aws_lb_target_group.entry[0]')
    check(target.get('name') == name and target.get('port') == 8443 and target.get('protocol') == 'TCP' and
          target.get('target_type') == 'instance' and target.get('vpc_id') == vpc_id and
          target.get('proxy_protocol_v2') in (None, False) and len(target.get('health_check') or []) == 1 and
          target['health_check'][0].get('enabled') is True and target['health_check'][0].get('protocol') == 'TCP' and
          target['health_check'][0].get('port') == 'traffic-port' and
          not any(item.get('enabled') is not False for item in target.get('stickiness') or []))
    attachment = value('aws_lb_target_group_attachment.support[0]')
    check(attachment.get('target_id') == support_id and attachment.get('port') == 8443)
    listener = value('aws_lb_listener.https[0]')
    actions = listener.get('default_action') or []
    check(listener.get('protocol') == 'TCP' and listener.get('port') == 443 and len(actions) == 1 and actions[0].get('type') == 'forward' and
          not any(actions[0].get(key) for key in ('forward', 'redirect', 'fixed_response', 'authenticate_cognito', 'authenticate_oidc')))
    check(value('terraform_data.scope[0]').get('input') == domain and value('terraform_data.target_scope[0]').get('input') == support_id)
    link('aws_lb_listener.https[0]', 'load_balancer_arn', 'aws_lb.entry[0]', 'arn')
    link('aws_lb_target_group_attachment.support[0]', 'target_group_arn', 'aws_lb_target_group.entry[0]', 'arn')
    target_arn = target.get('arn')
    if target_arn:
        check(actions[0].get('target_group_arn') == target_arn)
    else:
        unknown = rows['aws_lb_listener.https[0]']['change'].get('after_unknown', {}).get('default_action') or []
        check(actions[0].get('target_group_arn') is None and
              _unknown(rows['aws_lb_target_group.entry[0]']['change'].get('after_unknown', {}).get('arn')) and
              len(unknown) == 1 and _unknown(unknown[0].get('target_group_arn')))

    groups = [value('aws_security_group.entry[0]'), value('aws_security_group.target[0]')]
    for index, group in enumerate(groups):
        check(group.get('vpc_id') == vpc_id and group.get('name') == name + ('-entry' if index == 0 else '-target'))
    # A group being created has no ID and must declare no rules; an existing one may list only the reviewed rules.
    entry_id = groups[0].get('id')
    check(_lists_only(groups[0].get('ingress'), 443, cidrs=('0.0.0.0/0',)) if entry_id and published_ingress
          else not groups[0].get('ingress'))
    check(_lists_only(groups[0].get('egress'), 8443, cidrs=(support_ip + '/32',)) if entry_id else not groups[0].get('egress'))
    check(_lists_only(groups[1].get('ingress'), 8443, groups=(entry_id,)) if entry_id and groups[1].get('id')
          else not groups[1].get('ingress'))
    check(not groups[1].get('egress'))
    outbound = value('aws_vpc_security_group_egress_rule.entry_to_support[0]')
    inbound = value('aws_vpc_security_group_ingress_rule.support_from_entry[0]')
    for rule in (outbound, inbound):
        check(rule.get('ip_protocol') == 'tcp' and rule.get('from_port') == 8443 and rule.get('to_port') == 8443 and
              not rule.get('cidr_ipv6') and not rule.get('prefix_list_id'))
    check(outbound.get('cidr_ipv4') == support_ip + '/32' and not outbound.get('referenced_security_group_id') and
          not inbound.get('cidr_ipv4'))
    for row, field, owner in ((lb, 'security_groups', groups[0]), (outbound, 'security_group_id', groups[0]),
                              (inbound, 'security_group_id', groups[1]), (inbound, 'referenced_security_group_id', groups[0])):
        expected_id = owner.get('id')
        current = row.get(field)
        if expected_id:
            check(re.fullmatch(r'sg-(?:[0-9a-f]{8}|[0-9a-f]{17})', expected_id) is not None and
                  current == ([expected_id] if field == 'security_groups' else expected_id))
        else:
            # Source and saved-plan binding plus post-apply live verification
            # must establish these computed references before publication.
            address = ('aws_lb.entry[0]' if row is lb else 'aws_vpc_security_group_egress_rule.entry_to_support[0]' if row is outbound
                       else 'aws_vpc_security_group_ingress_rule.support_from_entry[0]')
            owner_address = 'aws_security_group.entry[0]' if owner is groups[0] else 'aws_security_group.target[0]'
            check((current in (None, [], [None]) if field == 'security_groups' else current is None) and
                  _unknown(rows[owner_address]['change'].get('after_unknown', {}).get('id')) and
                  _unknown(rows[address]['change'].get('after_unknown', {}).get(field)))

    if smoke_source_cidr is not None:
        ingress = value(SMOKE_INGRESS)
        check(ingress.get('cidr_ipv4') == smoke_source_cidr and ingress.get('ip_protocol') == 'tcp' and
              ingress.get('from_port') == 443 and ingress.get('to_port') == 443 and
              not any(ingress.get(key) for key in ('cidr_ipv6', 'prefix_list_id', 'referenced_security_group_id')))
        link(SMOKE_INGRESS, 'security_group_id', 'aws_security_group.entry[0]', 'id')
        return {'public_resources': len(changes), 'public_ingress': True, 'public_dns': False, 'apply_authorized': False}

    return {'public_resources': len(changes), 'public_ingress': False, 'public_dns': False, 'apply_authorized': False}


def _require_unrelated_noops(plan):
    for row in plan['resource_changes']:
        if row.get('mode') != 'managed' or row['address'].startswith(PREFIX):
            continue
        change = row.get('change', {})
        if change.get('actions') != ['no-op'] or change.get('before') != change.get('after'):
            raise ValueError('Public-entry operation must leave unrelated resources unchanged')


def _private_dns_addresses(domain):
    return {f'{kind}.private["{label}.{domain}"]' for kind in ('aws_route53_zone', 'aws_route53_record')
            for label in ('iam', 'register')}


def _validate_private_dns(rows, *, domain, vpc_id, support_ip, environment, shared_base, side, partial=False):
    tags = {'KitEnvironment': environment, 'KitSharedBase': shared_base, 'KitProfile': kit_profile(environment),
            'ManagedBy': 'mosip-sandbox-kit', 'created-by-sandbox-kit': 'true',
            'sandbox-kit-environment': environment + '-sandbox-kit'}
    for label in ('iam', 'register'):
        host = f'{label}.{domain}'
        zone_row = rows.get(f'aws_route53_zone.private["{host}"]')
        record_row = rows.get(f'aws_route53_record.private["{host}"]')
        zone = zone_row['change'][side] if zone_row else None
        record = record_row['change'][side] if record_row else None
        if zone:
            vpcs = zone.get('vpc') or []
            if (zone.get('name', '').lower().rstrip('.') != host or len(vpcs) != 1 or
                    vpcs[0].get('vpc_id') != vpc_id or
                    any((zone.get('tags') or {}).get(k) != v for k, v in tags.items())):
                raise ValueError('Private DNS zone differs from the reviewed name, VPC or tags')
        if record:
            if (record.get('name', '').lower().rstrip('.') != host or record.get('type') != 'A' or
                    record.get('ttl') != 300 or record.get('records') != [support_ip] or record.get('alias')):
                raise ValueError('Private DNS record differs from the reviewed support address')
            zone_id = (zone.get('id') or zone.get('zone_id')) if zone else None
            if zone_id and record.get('zone_id') != zone_id:
                raise ValueError('Private DNS record belongs to a different zone')
            if not zone and not partial:
                raise ValueError('Private DNS record has no reviewed zone')


def validate_publication_change(plan, action, *, public_zone_id, environment, domain, vpc_id, subnet_ids, support_id, support_ip, shared_base, support_security_group_ids=None):
    """Check the public-entry portion of a publish or unpublish plan, without authorizing it.

    The caller must bind the plan and its sources and verify current AWS,
    application and VPN DNS state.
    """
    if action not in ('publish', 'unpublish') or not isinstance(public_zone_id, str) or not re.fullmatch(r'Z[A-Z0-9]{8,31}', public_zone_id):
        raise ValueError('Invalid public-entry publication scope')
    if not isinstance(plan, dict) or plan.get('errored') or plan.get('complete') is False or not isinstance(plan.get('resource_changes'), list):
        raise ValueError('Incomplete public-entry plan')
    _require_unrelated_noops(plan)
    hosts = {label + '.' + domain for label in ('iam', 'register')}
    ingress = 'aws_vpc_security_group_ingress_rule.entry_https[0]'
    aliases = {'aws_route53_record.public["%s"]' % host for host in hosts}
    public_addresses = aliases | {ingress}
    changes = [row for row in plan['resource_changes'] if isinstance(row, dict) and row.get('mode') == 'managed' and
               str(row.get('address', '')).startswith(PREFIX)]
    addresses = [row['address'][len(PREFIX):] for row in changes]
    private_addresses = _private_dns_addresses(domain)
    permitted = (PREPARE_ADDRESSES | public_addresses | private_addresses,)
    if action == 'unpublish':
        # Old published entries may predate the private zones and must remain removable.
        permitted += (PREPARE_ADDRESSES | public_addresses,)
    if len(addresses) != len(set(addresses)) or set(addresses) not in permitted:
        raise ValueError('Public-entry publication has unexpected or missing resource owners')
    rows = {row['address'][len(PREFIX):]: row for row in changes}
    base_rows = []
    for address in PREPARE_ADDRESSES:
        row = rows[address]
        change = row.get('change', {})
        if change.get('actions') != ['no-op'] or not isinstance(change.get('after'), dict) or change.get('before') != change['after']:
            raise ValueError('Public-entry foundation must be unchanged during publication')
        cloned = copy.deepcopy(row)
        cloned['change']['actions'] = ['create']
        cloned['change']['before'] = None
        base_rows.append(cloned)
    validate_prepare({'resource_changes': base_rows}, environment, domain, vpc_id, subnet_ids, support_id, support_ip, shared_base,
                     published_ingress=action == 'unpublish')
    expected_action, side = (['create'], 'after') if action == 'publish' else (['delete'], 'before')
    for address in public_addresses | (private_addresses & set(rows)):
        row = rows[address]
        if (row.get('type') != address.split('.', 1)[0] or row.get('change', {}).get('actions') != expected_action or
                not isinstance(row['change'].get(side), dict) or
                row['change'].get('before' if action == 'publish' else 'after') is not None):
            raise ValueError('Public-entry publication has an unexpected type or action')

    _validate_private_dns(rows, domain=domain, vpc_id=vpc_id, support_ip=support_ip,
                          environment=environment, shared_base=shared_base, side=side)

    lb = rows['aws_lb.entry[0]']['change']['after']
    group = rows['aws_security_group.entry[0]']['change']['after']
    rule = rows[ingress]['change'][side]
    tags = rule.get('tags') or {}
    expected_tags = {'KitEnvironment': environment, 'KitSharedBase': shared_base, 'KitProfile': kit_profile(environment),
                     'ManagedBy': 'mosip-sandbox-kit', 'created-by-sandbox-kit': 'true',
                     'sandbox-kit-environment': environment + '-sandbox-kit'}
    if (not group.get('id') or rule.get('security_group_id') != group['id'] or
            rule.get('cidr_ipv4') != '0.0.0.0/0' or rule.get('ip_protocol') != 'tcp' or
            rule.get('from_port') != 443 or rule.get('to_port') != 443 or rule.get('cidr_ipv6') or
            rule.get('referenced_security_group_id') or rule.get('prefix_list_id') or
            any(tags.get(key) != expected for key, expected in expected_tags.items())):
        raise ValueError('Public ingress differs from the reviewed HTTPS rule')
    if not isinstance(lb.get('dns_name'), str) or not isinstance(lb.get('zone_id'), str):
        raise ValueError('The existing load balancer DNS identity is unavailable')
    for hostname in hosts:
        record = rows['aws_route53_record.public["%s"]' % hostname]['change'][side]
        alias = record.get('alias') or []
        ttl = record.get('ttl')
        valid_ttl = ttl is None or (action == 'unpublish' and type(ttl) is int and ttl == 0)
        if (record.get('name', '').lower().rstrip('.') != hostname or record.get('type') != 'A' or
                record.get('zone_id') != public_zone_id or record.get('records') or not valid_ttl or len(alias) != 1 or
                str(alias[0].get('name', '')).lower().rstrip('.') != lb['dns_name'].lower().rstrip('.') or
                alias[0].get('zone_id') != lb['zone_id'] or alias[0].get('evaluate_target_health') is not False or
                any(record.get(key) for key in ('set_identifier', 'health_check_id', 'weighted_routing_policy',
                                                'latency_routing_policy', 'failover_routing_policy', 'geolocation_routing_policy',
                                                'geoproximity_routing_policy', 'cidr_routing_policy', 'multivalue_answer_routing_policy'))):
            raise ValueError('Public DNS differs from the reviewed load balancer aliases')
    return {'public_resources': len(changes), 'action': action, 'apply_authorized': False}


def validate_destroy(plan, *, public_zone_id, environment, domain, vpc_id, subnet_ids, support_id, support_ip, shared_base, support_security_group_ids=None):
    """Check the public-entry portion of a destroy plan, not live ownership or authorization."""
    if not isinstance(public_zone_id, str) or not re.fullmatch(r'Z[A-Z0-9]{8,31}', public_zone_id):
        raise ValueError('Invalid public-entry publication scope')
    if not isinstance(plan, dict) or plan.get('errored') or plan.get('complete') is False or not isinstance(plan.get('resource_changes'), list):
        raise ValueError('Incomplete public-entry plan')
    changes = [row for row in plan['resource_changes'] if isinstance(row, dict) and row.get('mode') == 'managed' and
               str(row.get('address', '')).startswith(PREFIX)]
    addresses = [row['address'][len(PREFIX):] for row in changes]
    public = {'aws_vpc_security_group_ingress_rule.entry_https[0]'} | {
        'aws_route53_record.public["%s.%s"]' % (label, domain) for label in ('iam', 'register')}
    address_set = set(addresses)
    private = _private_dns_addresses(domain)
    if len(addresses) != len(address_set) or not address_set <= PREPARE_ADDRESSES | public | private:
        raise ValueError('Public-entry destroy has unexpected or missing resource owners')
    if address_set not in (PREPARE_ADDRESSES, PREPARE_ADDRESSES | public, PREPARE_ADDRESSES | public | private):
        return validate_partial_destroy(changes, public_zone_id=public_zone_id, environment=environment, domain=domain,
                                        vpc_id=vpc_id, subnet_ids=subnet_ids, support_id=support_id, support_ip=support_ip,
                                        shared_base=shared_base)
    base_rows, public_rows = [], []
    for row in changes:
        address = row['address'][len(PREFIX):]
        change = row.get('change', {})
        if (row.get('type') != address.split('.', 1)[0] or change.get('actions') != ['delete'] or
                not isinstance(change.get('before'), dict) or change.get('after') is not None):
            raise ValueError('Public-entry destroy must delete only reviewed owners')
        cloned = copy.deepcopy(row)
        if address in PREPARE_ADDRESSES:
            prior = cloned['change']['before']
            cloned['change'] = {'actions': ['no-op'], 'before': prior, 'after': prior, 'after_unknown': {}}
            base_rows.append(cloned)
        else:
            public_rows.append(cloned)
    scope = dict(environment=environment, domain=domain, vpc_id=vpc_id, subnet_ids=subnet_ids,
                 support_id=support_id, support_ip=support_ip, shared_base=shared_base)
    if public_rows:
        validate_publication_change({'resource_changes': base_rows + public_rows}, 'unpublish', public_zone_id=public_zone_id, **scope)
    else:
        for row in base_rows:
            row['change']['actions'] = ['create']
            row['change']['before'] = None
        validate_prepare({'resource_changes': base_rows}, **scope)
    return {'public_resources': len(changes), 'was_published': bool(public_rows), 'apply_authorized': False}


def validate_partial_destroy(changes, *, public_zone_id, environment, domain, vpc_id, subnet_ids, support_id, support_ip, shared_base):
    """Validate a subset left by an interrupted apply, using only owners whose identity and links can be proved."""
    if (not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', environment) or not domain.startswith(environment + '.') or
            len(domain) > 240 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in domain.split('.')) or
            not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', shared_base) or
            not re.fullmatch(r'vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})', vpc_id) or
            not re.fullmatch(r'i-(?:[0-9a-f]{8}|[0-9a-f]{17})', support_id) or
            not subnet_ids or len(set(subnet_ids)) != len(subnet_ids) or
            any(not re.fullmatch(r'subnet-(?:[0-9a-f]{8}|[0-9a-f]{17})', subnet) for subnet in subnet_ids)):
        raise ValueError('Invalid partial public-entry scope')
    ip = ipaddress.ip_address(support_ip)
    if ip.version != 4 or not any(ip in ipaddress.ip_network(cidr) for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError('Invalid partial public-entry support address')
    name = 'sbk-public-' + hashlib.sha256(environment.encode()).hexdigest()[:12]
    tags = {'KitEnvironment': environment, 'KitSharedBase': shared_base, 'KitProfile': kit_profile(environment),
            'ManagedBy': 'mosip-sandbox-kit', 'created-by-sandbox-kit': 'true',
            'sandbox-kit-environment': environment + '-sandbox-kit'}
    rows = {}
    for row in changes:
        local = row['address'][len(PREFIX):]
        change = row.get('change', {})
        if (row.get('type') != local.split('.', 1)[0] or change.get('actions') != ['delete'] or
                not isinstance(change.get('before'), dict) or change.get('after') is not None):
            raise ValueError('Partial public-entry cleanup must only delete reviewed owners')
        value = change['before']
        if local.split('.', 1)[0] not in UNTAGGED_TYPES and any((value.get('tags') or {}).get(k) != v for k, v in tags.items()):
            raise ValueError('Partial public-entry owner tags differ from the reviewed environment')
        rows[local] = value

    def require(condition):
        if not condition:
            raise ValueError('Partial public-entry owner identity or links differ from the reviewed scope')

    entry = rows.get('aws_security_group.entry[0]')
    target_sg = rows.get('aws_security_group.target[0]')
    for group, suffix in ((entry, '-entry'), (target_sg, '-target')):
        if group is not None:
            require(group.get('name') == name + suffix and group.get('vpc_id') == vpc_id and
                    isinstance(group.get('id'), str) and re.fullmatch(r'sg-(?:[0-9a-f]{8}|[0-9a-f]{17})', group['id']))
    lb = rows.get('aws_lb.entry[0]')
    tg = rows.get('aws_lb_target_group.entry[0]')
    if lb is not None:
        require(entry is not None and lb.get('name') == name and lb.get('internal') is False and
                lb.get('load_balancer_type') == 'network' and set(lb.get('subnets') or []) == set(subnet_ids) and
                lb.get('security_groups') == [entry['id']])
    if tg is not None:
        require(tg.get('name') == name and tg.get('vpc_id') == vpc_id and tg.get('target_type') == 'instance' and
                tg.get('protocol') == 'TCP' and tg.get('port') == 8443)
    listener = rows.get('aws_lb_listener.https[0]')
    if listener is not None:
        actions = listener.get('default_action') or []
        require(lb is not None and tg is not None and bool(lb.get('arn')) and bool(tg.get('arn')) and listener.get('load_balancer_arn') == lb.get('arn') and
                listener.get('protocol') == 'TCP' and listener.get('port') == 443 and len(actions) == 1 and
                actions[0].get('type') == 'forward' and actions[0].get('target_group_arn') == tg.get('arn'))
    attachment = rows.get('aws_lb_target_group_attachment.support[0]')
    if attachment is not None:
        require(tg is not None and bool(tg.get('arn')) and attachment.get('target_group_arn') == tg.get('arn') and
                attachment.get('target_id') == support_id and attachment.get('port') == 8443)
    for address, owner, port in (('aws_vpc_security_group_ingress_rule.entry_https[0]', entry, 443),
                                  ('aws_vpc_security_group_egress_rule.entry_to_support[0]', entry, 8443),
                                  ('aws_vpc_security_group_ingress_rule.support_from_entry[0]', target_sg, 8443)):
        rule = rows.get(address)
        if rule is not None:
            require(owner is not None and rule.get('security_group_id') == owner['id'] and rule.get('ip_protocol') == 'tcp' and
                    rule.get('from_port') == port and rule.get('to_port') == port and not rule.get('cidr_ipv6') and not rule.get('prefix_list_id'))
            if port == 443:
                require(rule.get('cidr_ipv4') == '0.0.0.0/0' and not rule.get('referenced_security_group_id'))
            elif address.startswith('aws_vpc_security_group_egress'):
                require(rule.get('cidr_ipv4') == support_ip + '/32' and not rule.get('referenced_security_group_id'))
            else:
                require(entry is not None and rule.get('referenced_security_group_id') == entry['id'] and not rule.get('cidr_ipv4'))
    for label in ('register', 'iam'):
        hostname = label + '.' + domain
        record = rows.get('aws_route53_record.public["%s"]' % hostname)
        if record is not None:
            alias = record.get('alias') or []
            require(lb is not None and bool(lb.get('dns_name')) and bool(lb.get('zone_id')) and record.get('name', '').rstrip('.') == hostname and record.get('type') == 'A' and
                    record.get('zone_id') == public_zone_id and len(alias) == 1 and
                    str(alias[0].get('name', '')).rstrip('.') == str(lb.get('dns_name', '')).rstrip('.') and
                    alias[0].get('zone_id') == lb.get('zone_id') and alias[0].get('evaluate_target_health') is False and
                    not record.get('records') and (record.get('ttl') is None or (type(record.get('ttl')) is int and record.get('ttl') == 0)) and
                    not any(record.get(key) for key in ('set_identifier', 'health_check_id', 'weighted_routing_policy',
                                                       'latency_routing_policy', 'failover_routing_policy', 'geolocation_routing_policy',
                                                       'geoproximity_routing_policy', 'cidr_routing_policy', 'multivalue_answer_routing_policy')))
    wrapped = {address: {'change': {'before': value}} for address, value in rows.items()}
    _validate_private_dns(wrapped, domain=domain, vpc_id=vpc_id, support_ip=support_ip,
                          environment=environment, shared_base=shared_base, side='before', partial=True)
    for address, expected in (('terraform_data.scope[0]', domain), ('terraform_data.target_scope[0]', support_id)):
        if address in rows:
            require(rows[address].get('input') == expected)
    return {'public_resources': len(rows), 'was_published': any(address.startswith('aws_route53_record.public[') for address in rows),
            'apply_authorized': False}


def validate_smoke_destroy(plan, *, smoke_source_cidr, environment, domain, vpc_id, subnet_ids, shared_base, public_zone_id, **_scope):
    """Validate any owned subset left by a failed smoke create before cleanup."""
    if (not isinstance(plan, dict) or plan.get('errored') or plan.get('complete') is False or
            not isinstance(plan.get('resource_changes'), list)):
        raise ValueError('Incomplete public-entry smoke cleanup plan')
    _require_unrelated_noops(plan)
    public_rows = [row for row in plan['resource_changes'] if row.get('mode') == 'managed' and
                   row.get('address', '').startswith(PREFIX)]
    if not public_rows:
        return {'public_resources': 0, 'public_ingress': False, 'public_dns': False, 'already_absent': True}
    scope = dict(environment=environment, domain=domain, vpc_id=vpc_id,
                 subnet_ids=subnet_ids, shared_base=shared_base)
    try:
        source = ipaddress.IPv4Network(smoke_source_cidr, strict=True)
        if (not isinstance(environment, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', environment) or
                not isinstance(domain, str) or not domain.startswith(environment + '.') or len(domain) > 240 or
                not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in domain.split('.')) or
                not isinstance(vpc_id, str) or not re.fullmatch(r'vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})', vpc_id) or
                not isinstance(subnet_ids, list) or not subnet_ids or len(set(subnet_ids)) != len(subnet_ids) or
                any(not isinstance(s, str) or not re.fullmatch(r'subnet-(?:[0-9a-f]{8}|[0-9a-f]{17})', s) for s in subnet_ids) or
                not isinstance(shared_base, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', shared_base) or
                not isinstance(public_zone_id, str) or not re.fullmatch(r'Z[A-Z0-9]{8,31}', public_zone_id) or
                source.prefixlen != 32 or not source.network_address.is_global or source.network_address.is_multicast):
            raise ValueError()
    except (TypeError, ValueError):
        raise ValueError('Invalid public-entry smoke cleanup scope') from None
    source = str(source)
    expected_public = {f'aws_route53_record.public["{label}.{domain}"]' for label in ('register', 'iam')}
    allowed = SMOKE_ADDRESSES | expected_public
    rows = {}
    for row in public_rows:
        change = row['change']
        address = row['address'][len(PREFIX):]
        if (address not in allowed or address in rows or row.get('type') != address.split('.', 1)[0] or
                change.get('actions') != ['delete'] or not isinstance(change.get('before'), dict) or
                change.get('after') is not None):
            raise ValueError('Smoke cleanup must delete only reviewed entry resources')
        rows[address] = change['before']
    if not rows:
        return {'public_resources': 0, 'public_ingress': False, 'public_dns': False, 'already_absent': True}

    name = 'sbk-public-' + hashlib.sha256(environment.encode()).hexdigest()[:12]
    tags = {'KitEnvironment': environment, 'KitSharedBase': shared_base, 'KitProfile': kit_profile(environment),
            'ManagedBy': 'mosip-sandbox-kit', 'created-by-sandbox-kit': 'true',
            'sandbox-kit-environment': environment + '-sandbox-kit'}

    def check(condition):
        if not condition:
            raise ValueError('Smoke cleanup differs from the reviewed partial resource scope')

    def owned(obj):
        values = obj.get('tags') or {}
        check(all(values.get(key) == value for key, value in tags.items()))

    if 'terraform_data.scope[0]' in rows:
        check(rows['terraform_data.scope[0]'].get('input') == domain)
    if 'aws_security_group.entry[0]' in rows:
        group = rows['aws_security_group.entry[0]']
        owned(group)
        # Once the standalone smoke rule exists, a refresh also lists it inside the group's own ingress attribute.
        # Accept exactly that one rule (and only while the rule resource is also being deleted); nothing else.
        inline = group.get('ingress') or []
        check(group.get('name') == name + '-entry' and group.get('vpc_id') == vpc_id and not group.get('egress') and
              (not inline or (SMOKE_INGRESS in rows and len(inline) == 1 and
                              inline[0].get('cidr_blocks') == [source] and inline[0].get('protocol') == 'tcp' and
                              inline[0].get('from_port') == 443 and inline[0].get('to_port') == 443 and
                              not any(inline[0].get(key) for key in
                                      ('ipv6_cidr_blocks', 'prefix_list_ids', 'security_groups', 'self')))))
    if SMOKE_INGRESS in rows:
        ingress = rows[SMOKE_INGRESS]
        owned(ingress)
        check('aws_security_group.entry[0]' in rows and
              ingress.get('security_group_id') == rows['aws_security_group.entry[0]'].get('id') and
              ingress.get('cidr_ipv4') == source and ingress.get('ip_protocol') == 'tcp' and
              ingress.get('from_port') == 443 and ingress.get('to_port') == 443 and
              not any(ingress.get(key) for key in ('cidr_ipv6', 'referenced_security_group_id', 'prefix_list_id')))
    if 'aws_lb.entry[0]' in rows:
        lb = rows['aws_lb.entry[0]']
        owned(lb)
        check('aws_security_group.entry[0]' in rows and lb.get('name') == name and
              lb.get('internal') is False and lb.get('load_balancer_type') == 'network' and
              lb.get('ip_address_type') == 'ipv4' and set(lb.get('subnets') or []) == set(subnet_ids) and
              lb.get('security_groups') == [rows['aws_security_group.entry[0]'].get('id')])
    if 'aws_lb_target_group.entry[0]' in rows:
        target = rows['aws_lb_target_group.entry[0]']
        owned(target)
        check(target.get('name') == name and target.get('vpc_id') == vpc_id and target.get('port') == 8443 and
              target.get('protocol') == 'TCP' and target.get('target_type') == 'instance')
    for address in expected_public & set(rows):
        record = rows[address]
        hostname = address.split('["', 1)[1].rstrip('"]')
        check('aws_lb.entry[0]' in rows and record.get('name', '').lower().rstrip('.') == hostname and
              record.get('zone_id') == public_zone_id and record.get('type') == 'A' and
              not record.get('records') and (record.get('ttl') is None or (record.get('ttl') == 0 and not isinstance(record.get('ttl'), bool))) and
              len(record.get('alias') or []) == 1)  # a refreshed alias record reports ttl 0 in its prior state
        alias = record['alias'][0]
        check(alias.get('name', '').lower().rstrip('.') == rows['aws_lb.entry[0]'].get('dns_name', '').lower().rstrip('.') and
              alias.get('zone_id') == rows['aws_lb.entry[0]'].get('zone_id') and
              alias.get('evaluate_target_health') is False)
    if 'aws_lb_listener.https[0]' in rows:
        listener = rows['aws_lb_listener.https[0]']
        check('aws_lb.entry[0]' in rows and 'aws_lb_target_group.entry[0]' in rows and
              listener.get('load_balancer_arn') == rows['aws_lb.entry[0]'].get('arn') and
              listener.get('protocol') == 'TCP' and listener.get('port') == 443 and
              len(listener.get('default_action') or []) == 1 and
              listener['default_action'][0].get('type') == 'forward' and
              listener['default_action'][0].get('target_group_arn') == rows['aws_lb_target_group.entry[0]'].get('arn'))
    return {'public_resources': len(rows), 'public_ingress': SMOKE_INGRESS in rows,
            'public_dns': False, 'already_absent': False, 'apply_authorized': False}


def validate_smoke_prepare(plan, *, environment, domain, vpc_id, subnet_ids, shared_base, smoke_source_cidr, public_zone_id):
    """Validate a source-restricted, targetless NLB and its exact temporary public aliases."""
    if (not isinstance(plan, dict) or plan.get('errored') or plan.get('complete') is False or
            not isinstance(plan.get('resource_changes'), list)):
        raise ValueError('Incomplete public-entry smoke plan')
    if (not isinstance(environment, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', environment) or
            not isinstance(domain, str) or not domain.startswith(environment + '.') or len(domain) > 240 or
            not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in domain.split('.')) or
            not isinstance(vpc_id, str) or not re.fullmatch(r'vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})', vpc_id) or
            not isinstance(subnet_ids, list) or not subnet_ids or
            any(not isinstance(s, str) or not re.fullmatch(r'subnet-(?:[0-9a-f]{8}|[0-9a-f]{17})', s) for s in subnet_ids) or
            len(set(subnet_ids)) != len(subnet_ids) or not isinstance(shared_base, str) or
            not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', shared_base) or
            not isinstance(public_zone_id, str) or not re.fullmatch(r'Z[A-Z0-9]{8,31}', public_zone_id)):
        raise ValueError('Invalid public-entry smoke review scope')
    try:
        source = ipaddress.IPv4Network(smoke_source_cidr, strict=True)
        if source.prefixlen != 32 or not source.network_address.is_global or source.network_address.is_multicast:
            raise ValueError()
    except (TypeError, ValueError):
        raise ValueError('Smoke entry requires one public IPv4 /32') from None
    _require_unrelated_noops(plan)
    rows = {row['address'][len(PREFIX):]: row for row in plan['resource_changes']
            if row.get('mode') == 'managed' and row.get('address', '').startswith(PREFIX)}
    dns_addresses = {f'aws_route53_record.public["{label}.{domain}"]' for label in ('register', 'iam')}
    if set(rows) != SMOKE_ADDRESSES | dns_addresses:
        raise ValueError('Public-entry smoke has unexpected or missing resource owners')
    for address, row in rows.items():
        if (row.get('type') != address.split('.', 1)[0] or row.get('change', {}).get('actions') != ['create'] or
                row['change'].get('before') is not None or not isinstance(row['change'].get('after'), dict)):
            raise ValueError('Public-entry smoke contains an unexpected type or action')
    def value(address):
        return rows[address]['change']['after']
    def check(condition):
        if not condition:
            raise ValueError('Public-entry smoke differs from the closed reviewed scope')
    required_tags = {'KitEnvironment': environment, 'KitSharedBase': shared_base, 'KitProfile': kit_profile(environment),
                     'ManagedBy': 'mosip-sandbox-kit', 'created-by-sandbox-kit': 'true',
                     'sandbox-kit-environment': environment + '-sandbox-kit'}
    name = 'sbk-public-' + hashlib.sha256(environment.encode()).hexdigest()[:12]
    for address in ('aws_lb.entry[0]', 'aws_lb_target_group.entry[0]', 'aws_security_group.entry[0]', SMOKE_INGRESS):
        tags = value(address).get('tags') or {}
        check(all(tags.get(key) == expected for key, expected in required_tags.items()))
    lb, target, group = value('aws_lb.entry[0]'), value('aws_lb_target_group.entry[0]'), value('aws_security_group.entry[0]')
    check(lb.get('name') == name and lb.get('internal') is False and lb.get('load_balancer_type') == 'network' and
          lb.get('ip_address_type') == 'ipv4' and lb.get('enable_cross_zone_load_balancing') is True and
          lb.get('enable_deletion_protection') is False and set(lb.get('subnets') or []) == set(subnet_ids))
    check(target.get('name') == name and target.get('port') == 8443 and target.get('protocol') == 'TCP' and
          target.get('target_type') == 'instance' and target.get('vpc_id') == vpc_id and
          len(target.get('health_check') or []) == 1 and target['health_check'][0].get('protocol') == 'TCP')
    check(group.get('name') == name + '-entry' and group.get('vpc_id') == vpc_id and
          not group.get('ingress') and not group.get('egress'))
    ingress = value(SMOKE_INGRESS)
    check(ingress.get('ip_protocol') == 'tcp' and ingress.get('from_port') == 443 and ingress.get('to_port') == 443 and
          ingress.get('cidr_ipv4') == str(source) and not ingress.get('cidr_ipv6') and
          not ingress.get('referenced_security_group_id') and not ingress.get('prefix_list_id'))
    if group.get('id'):
        check(ingress.get('security_group_id') == group['id'])
    else:
        check(ingress.get('security_group_id') is None and
              _unknown(rows[SMOKE_INGRESS]['change'].get('after_unknown', {}).get('security_group_id')))
    check(value('terraform_data.scope[0]').get('input') == domain)
    listener = value('aws_lb_listener.https[0]')
    actions = listener.get('default_action') or []
    check(listener.get('protocol') == 'TCP' and listener.get('port') == 443 and len(actions) == 1 and
          actions[0].get('type') == 'forward' and
          not any(actions[0].get(key) for key in ('forward', 'redirect', 'fixed_response', 'authenticate_cognito', 'authenticate_oidc')))
    if lb.get('arn'):
        check(listener.get('load_balancer_arn') == lb['arn'])
    else:
        check(listener.get('load_balancer_arn') is None and
              _unknown(rows['aws_lb.entry[0]']['change'].get('after_unknown', {}).get('arn')))
    if group.get('id'):
        check(lb.get('security_groups') == [group['id']])
    else:
        check(lb.get('security_groups') in (None, [], [None]) and
              _unknown(rows['aws_security_group.entry[0]']['change'].get('after_unknown', {}).get('id')) and
              _unknown(rows['aws_lb.entry[0]']['change'].get('after_unknown', {}).get('security_groups')))
    if target.get('arn'):
        check(actions[0].get('target_group_arn') == target['arn'])
    else:
        unknown = rows['aws_lb_listener.https[0]']['change'].get('after_unknown', {}).get('default_action') or []
        check(actions[0].get('target_group_arn') is None and
              _unknown(rows['aws_lb_target_group.entry[0]']['change'].get('after_unknown', {}).get('arn')) and
              len(unknown) == 1 and _unknown(unknown[0].get('target_group_arn')))
    for label in ('register', 'iam'):
        hostname = label + '.' + domain
        address = f'aws_route53_record.public["{hostname}"]'
        record = value(address)
        alias = record.get('alias') or []
        check(record.get('name', '').lower().rstrip('.') == hostname and record.get('zone_id') == public_zone_id and
              record.get('type') == 'A' and not record.get('records') and record.get('ttl') is None and len(alias) == 1 and
              alias[0].get('evaluate_target_health') is False)
        if lb.get('dns_name'):
            check(str(alias[0].get('name', '')).lower().rstrip('.') == lb['dns_name'].lower().rstrip('.') and
                  alias[0].get('zone_id') == lb.get('zone_id'))
        else:
            unknown = rows[address]['change'].get('after_unknown', {}).get('alias') or []
            check(not alias[0].get('name') and not alias[0].get('zone_id') and
                  _unknown(rows['aws_lb.entry[0]']['change'].get('after_unknown', {}).get('dns_name')) and
                  _unknown(rows['aws_lb.entry[0]']['change'].get('after_unknown', {}).get('zone_id')) and
                  len(unknown) == 1 and _unknown(unknown[0].get('name')) and _unknown(unknown[0].get('zone_id')))
    return {'public_resources': len(rows), 'public_ingress': True, 'public_dns': True, 'apply_authorized': False}


def validate_support_group_transition(plan, *, action, scope, opaque_attach_inputs_match=False):
    """Allow a reviewed entry plan to change only Main support's SG membership."""
    if action not in ('prepare', 'smoke-create', 'smoke-cleanup', 'destroy'):
        raise ValueError('Unsupported support attachment transition')
    if plan.get('errored') or plan.get('complete') is False or not isinstance(plan.get('resource_changes'), list):
        raise ValueError('Incomplete support attachment plan')

    attach = action not in ('smoke-cleanup', 'destroy')
    environment = scope['environment']
    name = environment + '-main-support-1'
    support_address = f'module.foundation[0].aws_instance.host["{name}"]'
    target_address = PREFIX + 'aws_security_group.target[0]'
    changes = plan['resource_changes']
    if action in ('smoke-cleanup', 'destroy') and not any(
            row.get('mode') == 'managed' and row.get('address', '').startswith(PREFIX) for row in changes):
        support_rows = [row for row in changes if row.get('address') == support_address]
        if (len(support_rows) != 1 or support_rows[0].get('type') != 'aws_instance' or
                support_rows[0].get('change', {}).get('actions') != ['no-op'] or
                support_rows[0]['change'].get('before') != support_rows[0]['change'].get('after')):
            raise ValueError('An already-absent smoke entry must leave Main support unchanged')
        before = support_rows[0]['change']['before']
        if (before.get('id') != scope['support_id'] or before.get('private_ip') != scope['support_ip'] or
                before.get('associate_public_ip_address') is not False or before.get('public_ip') or
                (before.get('tags') or {}).get('Name') != name or
                (before.get('tags') or {}).get('KitEnvironment') != environment):
            raise ValueError('The already-absent smoke cleanup targets another support host')
        if scope.get('support_security_group_ids') is not None and sorted(before.get('vpc_security_group_ids') or []) != sorted(scope['support_security_group_ids']):
            raise ValueError('Main support security groups differ from the retained inventory')
        _require_unrelated_noops(plan)
        return {'public_resources': 0, 'public_ingress': False, 'public_dns': False, 'already_absent': True}
    support_rows = [row for row in changes if row.get('address') == support_address]
    target_rows = [row for row in changes if row.get('address') == target_address]
    if action == 'destroy' and len(support_rows) == 1 and support_rows[0].get('change', {}).get('actions') == ['no-op']:
        support = support_rows[0]
        before = support['change'].get('before')
        target = target_rows[0]['change'].get('before') if len(target_rows) == 1 else None
        if (support.get('mode') != 'managed' or support.get('type') != 'aws_instance' or not isinstance(before, dict) or
                before != support['change'].get('after') or before.get('id') != scope['support_id'] or
                before.get('private_ip') != scope['support_ip'] or before.get('associate_public_ip_address') is not False or
                before.get('public_ip') or (before.get('tags') or {}).get('Name') != name or
                (before.get('tags') or {}).get('KitEnvironment') != environment or len(target_rows) > 1 or
                (target is not None and target.get('id') in (before.get('vpc_security_group_ids') or []))):
            raise ValueError('Partial entry removal must leave the reviewed unattached support host unchanged')
        if scope.get('support_security_group_ids') is not None and sorted(before.get('vpc_security_group_ids') or []) != sorted(scope['support_security_group_ids']):
            raise ValueError('Main support security groups differ from the retained inventory')
        entry_plan = dict(plan, resource_changes=[row for row in changes if row['address'] != support_address])
        _require_unrelated_noops(entry_plan)
        return validate_destroy(entry_plan, **scope)
    if len(support_rows) != 1 or len(target_rows) != 1:
        raise ValueError('The reviewed Main support and target group are required exactly once')

    support, target = support_rows[0], target_rows[0]
    change = support['change']
    before, after = change.get('before'), change.get('after')
    group_owner = target['change']['after' if attach else 'before']
    if (support.get('mode') != 'managed' or support.get('type') != 'aws_instance' or
            change.get('actions') != ['update'] or not isinstance(before, dict) or not isinstance(after, dict) or
            not isinstance(group_owner, dict)):
        raise ValueError('Public entry must update the existing Main support security groups')

    field = 'vpc_security_group_ids'
    before_groups, after_groups = before.get(field), after.get(field)
    target_id = group_owner.get('id')
    known_group = re.compile(r'sg-(?:[0-9a-f]{8}|[0-9a-f]{17})')
    opaque = attach and after_groups is None and change.get('after_unknown', {}).get(field) is True
    if (before.get('id') != scope['support_id'] or before.get('private_ip') != scope['support_ip'] or
            before.get('associate_public_ip_address') is not False or before.get('public_ip') or
            (before.get('tags') or {}).get('Name') != name or
            (before.get('tags') or {}).get('KitEnvironment') != environment or
            {key: value for key, value in before.items() if key != field} !=
            {key: value for key, value in after.items() if key != field} or
            not isinstance(before_groups, list) or not before_groups or
            any(not isinstance(item, str) or not known_group.fullmatch(item) for item in before_groups) or
            len(set(before_groups)) != len(before_groups) or (not isinstance(after_groups, list) and not opaque)):
        raise ValueError('Public entry would change more than Main support security group membership')

    if opaque:
        foundation = [row for row in changes if row.get('address') == 'aws_security_group.foundation[0]']
        other_unknowns = {key: value for key, value in change.get('after_unknown', {}).items() if key != field}
        expected_groups = scope.get('support_security_group_ids')
        if (not opaque_attach_inputs_match or len(foundation) != 1 or foundation[0].get('mode') != 'managed' or foundation[0].get('type') != 'aws_security_group' or
                foundation[0].get('change', {}).get('actions') != ['no-op'] or
                _contains_unknown(foundation[0]['change'].get('after_unknown', {})) or
                foundation[0]['change'].get('before') != foundation[0]['change'].get('after') or
                not isinstance(foundation[0]['change'].get('before'), dict) or
                foundation[0]['change']['before'].get('vpc_id') != scope['vpc_id'] or
                before_groups != [foundation[0]['change']['before'].get('id')] or before_groups != expected_groups or
                target.get('change', {}).get('actions') != ['create'] or target_id is not None or
                target['change'].get('after_unknown', {}).get('id') is not True or _contains_unknown(other_unknowns)):
            raise ValueError('Opaque security-group set is not bound to the reviewed inputs and baseline')
    elif attach and target_id is None:
        unknown = change.get('after_unknown', {}).get(field)
        if (not _unknown(target['change'].get('after_unknown', {}).get('id')) or
                not isinstance(unknown, list) or len(unknown) != len(after_groups) or
                sum(item is True for item in unknown) != 1 or
                any((item is True) != (group is None) for item, group in zip(unknown, after_groups)) or
                sorted(group for group in after_groups if group is not None) != sorted(before_groups)):
            raise ValueError('Cannot prove addition of only the reviewed target group')
    else:
        if not isinstance(target_id, str) or not known_group.fullmatch(target_id):
            raise ValueError('The reviewed target group ID is unavailable')
        retained_groups = [group for group in before_groups if group != target_id]
        if attach:
            valid = target_id not in before_groups and sorted(after_groups) == sorted(before_groups + [target_id])
        else:
            valid = target_id in before_groups and bool(retained_groups) and sorted(after_groups) == sorted(retained_groups)
        if not valid:
            raise ValueError('Public entry must attach or detach only the reviewed target group')

    expected_groups = scope.get('support_security_group_ids')
    if expected_groups is not None:
        baseline = before_groups if attach else after_groups
        if not isinstance(expected_groups, list) or not expected_groups or sorted(baseline) != sorted(expected_groups):
            raise ValueError('Main support security groups differ from the retained inventory')

    entry_plan = dict(plan, resource_changes=[row for row in changes if row['address'] != support_address])
    _require_unrelated_noops(entry_plan)
    if attach:
        return validate_prepare(entry_plan, **scope)
    if action == 'destroy':
        return validate_destroy(entry_plan, **scope)
    return validate_smoke_destroy(entry_plan, **scope)


# Entry resource types AWS cannot tag (or that have no AWS identity); every other owner must carry this environment's tag.
UNTAGGED_TYPES = frozenset({'terraform_data', 'aws_lb_listener', 'aws_lb_target_group_attachment', 'aws_route53_record'})


def validate_teardown_rows(rows, environment, zone_id=None):
    """Structural check of the entry resources inside a full capacity teardown plan.

    Any subset of the reviewed owners may be present (a teardown deletes whatever exists, including a partly applied entry), but each
    row may only be deleted, must be one of the reviewed owners, and must belong to this environment. Rows outside this module are
    not examined here.
    """
    if not isinstance(environment, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', environment):
        raise ValueError('Invalid public-entry teardown environment')
    allowed = PREPARE_ADDRESSES | {'aws_vpc_security_group_ingress_rule.entry_https[0]'}
    alias = re.compile(r'aws_route53_record\.public\["(?:register|iam)\.' + re.escape(environment) + r'\.[a-z0-9.-]+"\]')
    seen = set()
    for row in rows:
        address = str(row.get('address', ''))
        if not address.startswith(PREFIX):
            raise ValueError('Teardown public-entry rows must belong to the entry module')
        local = address[len(PREFIX):]
        is_alias = alias.fullmatch(local) is not None
        if is_alias or local == 'aws_vpc_security_group_ingress_rule.entry_https[0]':
            raise ValueError('Unpublish the public entry before capacity teardown')
        change = row.get('change', {})
        if local in seen or not (local in allowed or is_alias):
            raise ValueError('Teardown has an unexpected public-entry owner')
        if (row.get('type') != local.split('.', 1)[0] or change.get('actions') != ['delete'] or
                not isinstance(change.get('before'), dict) or change.get('after') is not None):
            raise ValueError('Teardown may only delete public-entry owners')
        before = change['before']
        if local.split('.', 1)[0] not in UNTAGGED_TYPES and (before.get('tags') or {}).get('KitEnvironment') != environment:
            raise ValueError('Teardown public-entry resource belongs to another environment')
        seen.add(local)
    return {'public_resources': len(seen), 'apply_authorized': False}

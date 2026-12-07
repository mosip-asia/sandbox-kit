#!/usr/bin/env python3
# Sandbox Kit implementation by Mehul Parmar.
"""Environment naming, DNS and TLS from sandbox-kit.config.json.

Every Kit environment, reference or selection profile, is declared once:
  environments.<id>.profile    a registered profile (terraform/profiles/profiles.json)
  environments.<id>.size       a registered size name (and one of the profile's sizes)
  environments.<id>.dns_suffix optional; defaults to dns.dns_suffix; domain = <id>.<dns_suffix>
  environments.<id>.tls.mode   "provided": an operator-supplied certificate for *.<domain>,
                               delivered with the protected host materials (the Kit does not issue certificates)
  environments.<id>.esignet.captcha  eSignet reCAPTCHA on (true) or off (false)
  environments.<id>.mosip_captcha   MOSIP pre-registration reCAPTCHA on (true) or off (false, the default). Reference profile only;
                               on needs the owner's MOSIP_CAPTCHA_SITE_KEY and MOSIP_CAPTCHA_SECRET_KEY, off needs neither
  environments.<id>.optional_groups  optional; {group: true|false} for the profile's optional groups
  environments.<id>.tags       optional non-secret AWS tags (Kit identity tags are derived, never set here)
  shared_base                  the shared base every environment runs beside: id and its machine groups
  capacity.vcpu_quota          the account's recorded vCPU quota for the capacity check
No secret value belongs in the file. Compilers take the environment id and
domain from here instead of literals.
"""
import argparse
import copy
import importlib.util
import ipaddress
import json
import os
import re
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
CONFIG = KIT / 'sandbox-kit.config.json'
ENV_ID = re.compile(r'^[a-z][a-z0-9-]{0,38}[a-z0-9]$')
LABEL = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
TLS_MODES = {'provided'}
# Fixed product host prefixes under the environment domain.
HOSTS = ('api', 'api-internal', 'iam', 'esignet', 'postgres', 'minio')
ENV_KEYS = {'profile', 'size', 'status', 'tls', 'esignet', 'mosip_captcha', 'dns_suffix', 'dns_records', 'optional_groups', 'tags', 'public_access'}
DNS_KEYS = {'dns_suffix', 'hosted_zone_id'}
TOP_KEYS = {'schema_version', 'note', 'allow_sensitive_debug_logs', 'dns', 'aws', 'github', 'compute', 'access', 'network', 'shared_base', 'capacity', 'environments'}
RESERVED_TAGS = {'KitEnvironment', 'KitSharedBase', 'KitProfile', 'ManagedBy', 'created-by-sandbox-kit', 'sandbox-kit-environment'}
PUBLIC_APPLICATIONS = frozenset({'register-id', 'iam'})


def public_access_problems(env_id, env, zone):
    """Validate the closed selection independently of deployment readiness."""
    access = env.get('public_access', {'applications': []})
    if not isinstance(access, dict) or set(access) != {'applications'}:
        return ['%s: public_access needs only an applications list' % env_id]
    applications = access['applications']
    if (not isinstance(applications, list) or any(not isinstance(item, str) for item in applications) or
            len(set(applications)) != len(applications) or set(applications) - PUBLIC_APPLICATIONS):
        return ['%s: public_access applications must be distinct; only register-id and iam are allowed' % env_id]
    if not applications:
        return []
    problems = []
    if set(applications) != PUBLIC_APPLICATIONS:
        problems.append('%s: public access must select register-id and iam together for sign-in' % env_id)
    if env.get('profile') not in ('rdi-reference', 'hackathon'):
        problems.append('%s: public access is available for the rdi-reference and hackathon profiles' % env_id)
    if env.get('dns_records') is not True or not zone:
        problems.append('%s: public access needs managed DNS and a hosted zone' % env_id)
    return problems


def selected_public_applications(env_id, config=None):
    """Return the validated fixed public-app allowlist selection."""
    config = config if config is not None else load()
    if env_id not in config.get('environments', {}):
        raise ValueError('Environment is not declared')
    env = config['environments'][env_id]
    problems = public_access_problems(env_id, env, config.get('dns', {}).get('hosted_zone_id'))
    if problems:
        raise ValueError('; '.join(problems))
    selected = set(env.get('public_access', {}).get('applications', []))
    return [application for application in ('register-id', 'iam') if application in selected]


# Settings a fork may omit. A default never carries an identity: account, region, repository,
# DNS suffix, the quota and each environment's profile and size must always be stated.
DEFAULT_SHARED_BASE = {'id': 'sandboxkit', 'vms': {'wireguard': {
    'count': 1, 'roles': ['wireguard'], 'instance_type': 't3a.medium', 'root_disk_gib': 64, 'data_disks': {}}}}
# The only region with a reviewed AMI baseline today. AMI ids are regional, so a fork in any other region
# must state compute.ami_id itself, and check() refuses to reuse this one elsewhere.
DEFAULT_REGION = 'ap-south-1'
DEFAULT_AMI_ID = 'ami-065d2b03fb493085a'
# The branch whose Actions runs may use the OIDC roles (bootstrap trusts exactly one).
DEFAULT_BRANCH = 'main'
# Local AWS CLI profile name the workflows write for Terraform and the read-only inspections.
DEFAULT_AWS_PROFILE = 'sandbox-a'
DEFAULT_QUOTA_BASIS = 'Operator-recorded AWS Running On-Demand Standard instances vCPU quota; confirm it read-only before a run.'


def state_bucket_name(account, region):
    return 'mosip-sandbox-kit-tfstate-%s-%s' % (account, region)


def chain_store_bucket_name(env_id, config=None):
    """Name the isolated environment credential and chain-state bucket."""
    config = config or load()
    if env_id not in config.get('environments', {}):
        raise ValueError('Environment %s is not declared in sandbox-kit.config.json' % env_id)
    return 'sbk-chain-%s-%s-%s' % (env_id, config['aws']['account_id'], config['aws']['region'])


def with_defaults(config):
    """Return a copy with omitted optional settings filled in, so a fork states only what differs.

    Defaults: aws.state_bucket derived from account and region; aws.profile; shared_base (id and WireGuard host);
    capacity.basis; per environment tls {mode: provided}, esignet {captcha: false}, mosip_captcha false and tags {}.
    Explicit values always win. Values already present are never altered."""
    config = copy.deepcopy(config)
    if not isinstance(config, dict):
        return config
    aws = config.get('aws')
    if isinstance(aws, dict) and 'state_bucket' not in aws and isinstance(aws.get('account_id'), str) and isinstance(aws.get('region'), str):
        aws['state_bucket'] = state_bucket_name(aws['account_id'], aws['region'])
    if isinstance(config.get('github'), dict):
        config['github'].setdefault('branch', DEFAULT_BRANCH)
    if isinstance(aws, dict):
        aws.setdefault('profile', DEFAULT_AWS_PROFILE)
        aws.setdefault('store_reader_roles', [])
        if 'compute' not in config and aws.get('region') == DEFAULT_REGION:
            config['compute'] = {'ami_id': DEFAULT_AMI_ID}
    base = config.setdefault('shared_base', {}) if isinstance(config.get('shared_base', {}), dict) else None
    if base is not None:
        base.setdefault('id', DEFAULT_SHARED_BASE['id'])
        base.setdefault('vms', copy.deepcopy(DEFAULT_SHARED_BASE['vms']))
    capacity = config.get('capacity')
    if isinstance(capacity, dict):
        capacity.setdefault('basis', DEFAULT_QUOTA_BASIS)
    for env in (config.get('environments') or {}).values() if isinstance(config.get('environments'), dict) else ():
        if isinstance(env, dict):
            env.setdefault('tls', {'mode': 'provided'})
            env.setdefault('esignet', {'captcha': False})
            env.setdefault('mosip_captcha', False)
    return config


SENSITIVE_DEBUG_VISIBILITIES = ('local', 'private')


def repository_visibility(environ=None):
    """Where this process runs, for the unmasked-logging guard: 'local' outside GitHub Actions; inside Actions the repository's visibility from the event
    payload ('private', 'public' or 'internal'), or 'unknown' when the payload is missing, unreadable or inconsistent. Unknown is treated as not private."""
    environ = os.environ if environ is None else environ
    if environ.get('GITHUB_ACTIONS') != 'true':
        return 'local'
    try:
        repository = json.loads(Path(environ['GITHUB_EVENT_PATH']).read_text(encoding='utf-8'))['repository']
        visibility, private = repository.get('visibility'), repository.get('private')
    except (KeyError, OSError, ValueError, TypeError, AttributeError):
        return 'unknown'
    if visibility is None and type(private) is bool:
        return 'private' if private else 'public'
    if visibility in ('private', 'public', 'internal') and (private is None or private is (visibility == 'private')):
        return visibility
    return 'unknown'


def allow_sensitive_debug_logs(config=None, environ=None):
    """The lab-only switch that bypasses the application's masking of diagnostic output. Omitted means false; anything but a JSON boolean is refused (a
    quoted "false" must never read as true, and a typo must not silently keep masking off or on). True is refused unless the process runs locally or in a
    private repository: a public repository's run logs can be read by anyone, so unmasked output must never reach them. A refusal raises the same
    ValueError as an invalid value, so every caller keeps its existing handling (the start fails; a diagnostic keeps masking on)."""
    value = (config if config is not None else load()).get('allow_sensitive_debug_logs', False)
    if type(value) is not bool:
        raise ValueError('allow_sensitive_debug_logs must be true or false')
    if value:
        visibility = repository_visibility(environ)
        if visibility not in SENSITIVE_DEBUG_VISIBILITIES:
            raise ValueError('allow_sensitive_debug_logs is refused in a %s repository: unmasked logs are allowed only in a private repository '
                             '(set it to false in sandbox-kit.config.json)' % visibility)
    return value


def load(path=None):
    return with_defaults(json.loads(Path(path or CONFIG).read_text()))


def valid_domain(domain):
    return len(domain) <= 253 and all(LABEL.match(label) for label in domain.split('.'))


NETWORK_KEYS = {'availability_zones', 'network_cidr', 'public_subnet_cidrs', 'private_subnet_cidrs', 'vpn_cidr', 'udp_port', 'mtu', 'egress'}


def network_problems(network, region):
    """The shared base's network design, which the shared-base generator turns into its access and egress inputs."""
    if not isinstance(network, dict) or set(network) != NETWORK_KEYS:
        return ['network needs exactly ' + ', '.join(sorted(NETWORK_KEYS))]
    problems = []
    zones = network['availability_zones']
    if not (isinstance(zones, list) and zones and len(set(zones)) == len(zones) and
            all(isinstance(z, str) and re.fullmatch(re.escape(region) + '[a-z]', z) for z in zones)):
        problems.append('network.availability_zones must be distinct zones of %s' % region)
    try:
        cidr = ipaddress.ip_network(network['network_cidr'])
        vpn = ipaddress.ip_network(network['vpn_cidr'])
        subnets = {key: [ipaddress.ip_network(c) for c in network[key]] for key in ('public_subnet_cidrs', 'private_subnet_cidrs')}
    except (ValueError, TypeError, KeyError):
        return problems + ['network CIDRs must be valid IPv4 networks']
    if not all(n.version == 4 and n.is_private for n in [cidr, vpn] + sum(subnets.values(), [])):
        problems.append('network CIDRs must be private IPv4')
    if cidr.overlaps(vpn):
        problems.append('network.vpn_cidr must not overlap network.network_cidr')
    flat = sum(subnets.values(), [])
    if any(not n.subnet_of(cidr) for n in flat) or any(a.overlaps(b) for i, a in enumerate(flat) for b in flat[i + 1:]):
        problems.append('network subnets must lie inside network_cidr and not overlap')
    if any(len(v) != len(zones) for v in subnets.values()):
        problems.append('network needs one public and one private subnet per availability zone')
    if not (isinstance(network['udp_port'], int) and 1 <= network['udp_port'] <= 65535 and isinstance(network['mtu'], int) and 576 <= network['mtu'] <= 9000):
        problems.append('network.udp_port and network.mtu must be valid')
    egress = network['egress']
    if not (isinstance(egress, dict) and set(egress) == {'enabled', 'public_subnet_index'} and isinstance(egress['enabled'], bool) and
            isinstance(egress['public_subnet_index'], int) and 0 <= egress['public_subnet_index'] < len(subnets['public_subnet_cidrs'])):
        problems.append('network.egress needs enabled and the index of a public subnet')
    return problems


def vpn_max_hours():
    """The longest personal VPN registration. It is defined once, in the program the gateway runs, which has to stand alone there."""
    source = Path(__file__).resolve().parents[1] / 'operations' / 'vpn_gateway_peers.py'
    spec = importlib.util.spec_from_file_location('kit_vpn_gateway_limits', source)
    program = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(program)
    return program.MAX_HOURS


def check(config, only_environment=None):
    from profile_selection import registry
    from profile_sizes import load_sizes
    config = with_defaults(config)
    problems = []
    reg = registry()
    if config.get('schema_version') != 1 or set(config) - TOP_KEYS or 'environments' not in config:
        problems.append('schema_version 1 with %s only' % ', '.join(sorted(TOP_KEYS - {'schema_version', 'note'})))
        return problems
    if 'allow_sensitive_debug_logs' in config and type(config['allow_sensitive_debug_logs']) is not bool:
        problems.append('allow_sensitive_debug_logs must be true or false')
    elif config.get('allow_sensitive_debug_logs') is True and repository_visibility() not in SENSITIVE_DEBUG_VISIBILITIES:
        problems.append('allow_sensitive_debug_logs is true but this repository is %s: unmasked logs are allowed only in a private repository' % repository_visibility())
    base = config.get('shared_base', {})
    if not (isinstance(base.get('id'), str) and ENV_ID.match(base['id']) and isinstance(base.get('vms'), dict)):
        problems.append('shared_base needs an id and its vms')
    quota = config.get('capacity', {}).get('vcpu_quota')
    if not (isinstance(quota, int) and quota > 0):
        problems.append('capacity.vcpu_quota must be a positive integer')
    suffix = config.get('dns', {}).get('dns_suffix')
    if not isinstance(suffix, str) or not valid_domain(suffix):
        problems.append('dns.dns_suffix must be a DNS name')
    zone = config.get('dns', {}).get('hosted_zone_id')
    if set(config.get('dns', {})) - DNS_KEYS or (zone is not None and not (isinstance(zone, str) and re.fullmatch(r'Z[A-Z0-9]{8,31}', zone))):
        problems.append('dns takes dns_suffix and an optional Route 53 hosted_zone_id (Z followed by 8 to 31 capitals or digits)')
    aws = config.get('aws', {})
    readers = aws.get('store_reader_roles', [])
    if (set(aws) - {'store_reader_roles'} != {'account_id', 'region', 'state_bucket', 'profile'} or
            not isinstance(readers, list) or any(not re.fullmatch(r'[A-Za-z0-9+=,.@_-]{1,64}', str(r)) for r in readers) or
            not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', aws.get('profile', '')) or
            not re.fullmatch(r'[0-9]{12}', aws.get('account_id', '')) or
            not re.fullmatch(r'[a-z]{2}-[a-z-]+-[0-9]', aws.get('region', '')) or
            not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', aws.get('state_bucket', ''))):
        problems.append('aws needs account_id and region (state_bucket and profile are optional) and nothing else')
    ami = config.get('compute', {}).get('ami_id') if isinstance(config.get('compute'), dict) else None
    if not (isinstance(ami, str) and re.fullmatch(r'ami-[0-9a-f]{8,17}', ami)):
        problems.append('compute.ami_id is required for region %s (a reviewed AMI exists only for %s)' % (aws.get('region'), DEFAULT_REGION))
    elif ami == DEFAULT_AMI_ID and aws.get('region') != DEFAULT_REGION:
        problems.append('compute.ami_id %s belongs to %s; state the reviewed AMI for %s' % (ami, DEFAULT_REGION, aws.get('region')))
    github = config.get('github', {})
    if (set(github) - {'repository', 'branch', 'authorized_actor_ids'} or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', github.get('repository', '')) or
            not re.fullmatch(r'[A-Za-z0-9_./-]+', github.get('branch', ''))):
        problems.append('github needs repository (owner/name); branch is optional and defaults to %s' % DEFAULT_BRANCH)
    operators = github.get('authorized_actor_ids', [])
    if (not isinstance(operators, list) or
            any(type(actor_id) is not int or actor_id <= 0 for actor_id in operators) or
            len(operators) != len(set(operators))):
        problems.append('github.authorized_actor_ids must be a list of unique positive GitHub user IDs')
    access = config.get('access', {})
    probe = access.get('private_probe_ip') if isinstance(access, dict) else None
    try:
        probe_ok = probe is None or (ipaddress.ip_address(probe).version == 4 and ipaddress.ip_address(probe).is_private)
    except ValueError:
        probe_ok = False
    if not isinstance(access, dict) or set(access) - {'private_probe_ip', 'personal_vpn_expiry_hours'} or not probe_ok:
        problems.append('access may only set private_probe_ip, a private IPv4 address, and personal_vpn_expiry_hours')
    expiry = access.get('personal_vpn_expiry_hours') if isinstance(access, dict) else None
    longest = vpn_max_hours()
    if isinstance(access, dict) and 'personal_vpn_expiry_hours' in access and (type(expiry) is not int or not 1 <= expiry <= longest):
        problems.append('access.personal_vpn_expiry_hours must be an integer from 1 to %d' % longest)
    if 'network' in config:
        problems.extend(network_problems(config['network'], aws.get('region', '')))
    references = [i for i, e in config['environments'].items() if e.get('profile') == 'rdi-reference']
    if len(references) > 1:
        problems.append('at most one rdi-reference environment')
    public = [i for i, e in config['environments'].items() if isinstance(e, dict) and isinstance(e.get('public_access'), dict) and e['public_access'].get('applications')]
    if len(public) > 1:
        problems.append('at most one environment selects public access (%s do); one AWS account has one public environment' % ', '.join(sorted(public)))
    entries = config['environments'].items() if only_environment is None else [
        (only_environment, config['environments'][only_environment])]
    for env_id, env in entries:
        if not ENV_ID.match(env_id):
            problems.append('%s: invalid environment id' % env_id)
        if env_id == INERT_REFERENCE_ID:
            problems.append('%s: reserved environment id' % env_id)
        if set(env) - ENV_KEYS or not {'profile', 'size', 'tls', 'esignet'} <= set(env):
            problems.append('%s: needs profile, size, tls and esignet only' % env_id)
            continue
        profile = reg['profiles'].get(env['profile'])
        if profile is None:
            problems.append('%s: unknown profile %s' % (env_id, env['profile']))
            continue
        if env['size'] not in reg['size_names']:
            problems.append('%s: size %s is not a registered size' % (env_id, env['size']))
        elif profile['kind'] == 'selection' and env['size'] not in load_sizes(env['profile'])['sizes']:
            problems.append('%s: profile %s has no size %s' % (env_id, env['profile'], env['size']))
        if 'dns_records' in env and (type(env['dns_records']) is not bool or (env['dns_records'] and not config.get('dns', {}).get('hosted_zone_id'))):
            problems.append('%s: dns_records is a boolean and needs dns.hosted_zone_id when true' % env_id)
        problems.extend(public_access_problems(env_id, env, config.get('dns', {}).get('hosted_zone_id')))
        if env['tls'].get('mode') not in TLS_MODES:
            problems.append('%s: tls.mode must be one of %s' % (env_id, sorted(TLS_MODES)))
        if type(env['esignet'].get('captcha')) is not bool or set(env['esignet']) != {'captcha'}:
            problems.append('%s: esignet needs one boolean captcha setting' % env_id)
        if type(env.get('mosip_captcha', False)) is not bool:
            problems.append('%s: mosip_captcha is a boolean' % env_id)
        elif env.get('mosip_captcha') and env['profile'] != 'rdi-reference':
            problems.append('%s: mosip_captcha applies to the reference profile only (a selection profile excludes pre-registration)' % env_id)
        groups = env.get('optional_groups', {})
        if groups:
            from profile_selection import load as load_selection
            known = set(load_selection(env['profile'])['optional_groups']) if profile['kind'] == 'selection' else set()
            if not isinstance(groups, dict) or set(groups) - known or not all(type(v) is bool for v in groups.values()):
                if profile['kind'] != 'selection' and isinstance(groups, dict) and groups == {'esignet': False}:
                    pass          # the reference chain never runs eSignet; the explicit off setting is the only one it accepts
                else:
                    problems.append('%s: optional_groups must map the profile\'s optional groups to booleans' % env_id)
            elif profile['kind'] == 'selection':
                import copy
                import profile_selection as ps
                state = copy.deepcopy(load_selection(env['profile']))
                for name, enabled in groups.items():
                    state['optional_groups'][name]['enabled'] = enabled
                for group, needs in sorted(ps.unmet_requirements(state).items()):
                    problems.append('%s: optional group %s needs %s on' % (env_id, group, ', '.join(needs)))
                import profile_sizes
                if profile_sizes.fits(env['profile'], env['size'], state) is False:
                    problems.append('%s: the recorded node requests of this group state do not fit a %s node' % (env_id, env['size']))
        tags = env.get('tags', {})
        if not isinstance(tags, dict) or RESERVED_TAGS & set(tags) or not all(isinstance(v, str) for v in tags.values()):
            problems.append('%s: tags must be strings and never a Kit identity tag' % env_id)
        domain = env_id + '.' + env.get('dns_suffix', suffix or '')
        if not valid_domain(domain):
            problems.append('%s: derived domain %s is not a DNS name' % (env_id, domain))
    return problems


def dns_record_names(env_id, profile, domain):
    """DNS names managed by capacity; the wildcard covers service hosts in selection profiles."""
    names = [domain, '*.' + domain]
    if profile == 'rdi-reference':
        names += ['iam-observ.' + domain, 'rancher.' + domain]
    return names


def dns_records(env_id, config=None):
    """The Route 53 zone and the names the environment's capacity stage manages, or None when it manages none."""
    config = config or load()
    env = config['environments'][env_id]
    zone = config.get('dns', {}).get('hosted_zone_id')
    if env.get('dns_records') is not True or not zone:
        return None
    domain = env_id + '.' + env.get('dns_suffix', config['dns']['dns_suffix'])
    return {'zone_id': zone, 'names': set(dns_record_names(env_id, env['profile'], domain))}


def environment(env_id, config=None):
    config = config or load()
    if env_id not in config['environments']:
        raise ValueError('Environment %s is not declared in sandbox-kit.config.json' % env_id)
    env = config['environments'][env_id]
    domain = env_id + '.' + env.get('dns_suffix', config['dns']['dns_suffix'])
    return {'id': env_id, 'profile': env['profile'], 'size': env['size'], 'domain': domain,
            'public_applications': list(env.get('public_access', {}).get('applications', [])),
            'hosts': {prefix: prefix + '.' + domain for prefix in HOSTS},
            'tls': {'mode': env['tls']['mode'], 'names': ['*.' + domain], 'terminates_at': 'support host NGINX'},
            'esignet': dict(env['esignet']), 'mosip_captcha': bool(env.get('mosip_captcha', False)), 'optional_groups': dict(env.get('optional_groups', {})), 'tags': dict(env.get('tags', {})),
            'dns_suffix': env.get('dns_suffix', config['dns']['dns_suffix']), 'status': env.get('status', '')}


def reference(config=None):
    config = config or load()
    ids = [i for i, e in config['environments'].items() if e['profile'] == 'rdi-reference']
    if len(ids) != 1:
        raise ValueError('Exactly one rdi-reference environment must be declared')
    return environment(ids[0], config)


# Product naming constants fixed by Terraform (bootstrap: name = "sandboxkit-actions-${key}";
# shared-access: local.name = "sandboxkit-${shared_base_id}"). They are not fork settings:
# changing them would rename deployed IAM roles and shared resources.
NAME_PREFIX = 'sandboxkit'
ROLE_PREFIX = NAME_PREFIX + '-actions'


def shared_identifiers(config=None):
    """Names of the shared base (WireGuard and access), derived from shared_base.id."""
    base = (config or load())['shared_base']['id']
    return {'id': base, 'guard_key': 'guards/shared/%s.lock' % base, 'state_prefix': 'shared/%s/base' % base,
            'role_name': '%s-shared-%s' % (ROLE_PREFIX, base),
            'access_host_name_tag': '%s-%s-wireguard' % (NAME_PREFIX, base)}


def foundation_key_name(env_id):
    """The EC2 key pair the machines layer creates (terraform/layers/machines: `sandboxkit-${environment_id}-foundation`).
    The environment id is in the middle, so a prefix test on the id also matches every other environment's key pair
    whose name starts with the same word (`sandboxkit-hackathon-small-foundation` starts with `sandboxkit-`)."""
    return 'sandboxkit-%s-foundation' % env_id


def identifiers(env_id, config=None):
    """Names derived from the environment id and shared base id, in the forms the guards, state
    layout and IAM bootstrap already use. Consumers take these instead of building them from literals."""
    config = config or load()
    if env_id not in config.get('environments', {}):
        raise ValueError('Environment %s is not declared in sandbox-kit.config.json' % env_id)
    account = config['aws']['account_id']
    label = env_id + '-sandbox-kit'
    role_name = '%s-env-%s' % (ROLE_PREFIX, env_id)
    return {'environment': env_id, 'label': label,
            'guard_key': 'guards/environments/%s.lock' % env_id,
            'state_prefix': 'environments/%s' % env_id,
            'role_name': role_name, 'role_arn': 'arn:aws:iam::%s:role/%s' % (account, role_name),
            'identity_tags': {'KitEnvironment': env_id, 'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': label},
            'foundation_hosts': {'main': env_id + '-main-1', 'support': env_id + '-support-1'},
            'shared': shared_identifiers(config)}


def aws_profile(config=None):
    """The local AWS CLI profile name (aws.profile, default sandbox-a)."""
    return (config or load())['aws']['profile']


def host_name(env_id, cluster, role, index=1):
    """Host names the machine contract creates: <environment>-<cluster>-<role>-<n> (cluster main or observ)."""
    return '%s-%s-%s-%d' % (env_id, cluster, role, index)


# Fixed product host prefixes the reference environment adds under its domain.
REFERENCE_HOST_PREFIXES = ('rancher', 'iam-observ', 'probe')


# A fork that declares only selection (for example hackathon) environments has no reference environment. Modules
# that serve the reference profile are still imported, so they receive this inert identity. No environment can be
# registered under its id (check() refuses it), so every reference guard comparing against it fails closed.
INERT_REFERENCE_ID = 'no-reference-declared'


def runner_source_path(config=None):
    """Where a GitHub-hosted runner checks the configured repository out: /home/runner/work/<name>/<name>/. Reviews bind source files under it, so it must follow
    the repository's own name, whatever a fork calls it."""
    name = (config or load())['github']['repository'].split('/')[1]
    return '/home/runner/work/%s/%s/' % (name, name)


def reference_identity(config=None):
    """Everything the reference-environment modules need to know about their registered environment."""
    config = config or load()
    if not any(e['profile'] == 'rdi-reference' for e in config['environments'].values()):
        names = {'KitEnvironment': INERT_REFERENCE_ID, 'created-by-sandbox-kit': 'true',
                 'sandbox-kit-environment': INERT_REFERENCE_ID + '-sandbox-kit'}
        domain = INERT_REFERENCE_ID + '.' + config['dns']['dns_suffix']
        return {'id': INERT_REFERENCE_ID, 'domain': domain, 'dns_suffix': config['dns']['dns_suffix'], 'declared': False,
                'account': config['aws']['account_id'], 'region': config['aws']['region'], 'bucket': config['aws']['state_bucket'],
                'profile': aws_profile(config), 'label': names['sandbox-kit-environment'], 'identity_tags': names,
                'state_prefix': 'environments/' + INERT_REFERENCE_ID,
                'hosts': {prefix: '%s.%s' % (prefix, domain) for prefix in REFERENCE_HOST_PREFIXES}}
    env = reference(config)
    names = identifiers(env['id'], config)
    scope = operation_scope(env['id'], config)
    domain = env['domain']
    return {'id': env['id'], 'domain': domain, 'dns_suffix': env['dns_suffix'], 'declared': True, 'account': scope['account'], 'region': scope['region'],
            'bucket': scope['bucket'], 'profile': aws_profile(config), 'label': names['label'],
            'identity_tags': names['identity_tags'], 'state_prefix': names['state_prefix'],
            'hosts': {prefix: '%s.%s' % (prefix, domain) for prefix in REFERENCE_HOST_PREFIXES}}


def public_environment_id(config=None):
    """The one environment that selects public access, or None when none does."""
    config = config or load()
    ids = [i for i, e in config['environments'].items() if isinstance(e.get('public_access'), dict) and e['public_access'].get('applications')]
    return ids[0] if len(ids) == 1 else None


def public_identity(config=None):
    """Identity of the environment that publishes, whatever its profile; the reference identity when none selects public access.

    It has the keys the public-entry modules read from reference_identity(): id, domain, account, region, profile,
    label and identity_tags."""
    config = config or load()
    env_id = public_environment_id(config)
    if env_id is None or config['environments'][env_id]['profile'] == 'rdi-reference':
        return reference_identity(config)
    ident = selection_identity(env_id, config)
    return {key: ident[key] for key in ('id', 'domain', 'account', 'region', 'bucket', 'profile', 'label', 'identity_tags', 'kit_profile')}


def selection_environments(config=None):
    """Registered environments that run a selection profile (every profile except rdi-reference)."""
    config = config or load()
    return [env_id for env_id, env in config['environments'].items() if env['profile'] != 'rdi-reference']


def default_selection_environment(config=None):
    """The one declared selection environment, or None when there are none or several (then name it explicitly)."""
    ids = selection_environments(config)
    return ids[0] if len(ids) == 1 else None


def selection_identity(env_id, config=None):
    """Everything the selection-profile modules need to know about one registered selection environment."""
    config = config or load()
    env = environment(env_id, config)
    if env['profile'] == 'rdi-reference':
        raise ValueError('%s is the reference environment, not a selection environment' % env_id)
    names = identifiers(env_id, config)
    scope = operation_scope(env_id, config)
    return {'id': env_id, 'kit_profile': env['profile'], 'domain': env['domain'], 'account': scope['account'],
            'region': scope['region'], 'bucket': scope['bucket'], 'profile': aws_profile(config), 'label': names['label'],
            'identity_tags': names['identity_tags'], 'ami_id': config['compute']['ami_id']}


def operation_scope(env_id, config=None):
    """Non-secret registered AWS and GitHub scope for guarded Actions operations."""
    config = config or load()
    if env_id not in config.get('environments', {}):
        raise ValueError('Environment %s is not declared in sandbox-kit.config.json' % env_id)
    if check(config, only_environment=env_id):
        raise ValueError('Invalid sandbox-kit.config.json operation scope')
    env = environment(env_id, config)
    aws = config['aws']
    return {'environment': env['id'], 'profile': env['profile'], 'size': env['size'],
            'account': aws['account_id'], 'region': aws['region'], 'bucket': aws['state_bucket'],
            'repository': config['github']['repository'],
            'role_arn': identifiers(env_id, config)['role_arn']}


def kit_configuration(env_id, cluster_id=None, offline_fixture=False, workload_values=None, config=None):
    """The configuration a compiler takes, for a selection-profile environment."""
    from profile_selection import for_environment, kept_names, selection_profiles
    env = environment(env_id, config)
    if env['profile'] not in selection_profiles():
        raise ValueError('The reference configuration comes from its reviewed private inputs, not from this helper')
    esignet = bool(kept_names(for_environment(env), 'esignet'))
    return {'profile': env['profile'], 'environment': env['id'], 'domain': env['domain'], 'cluster_id': cluster_id,
            'offline_fixture': offline_fixture, 'workload_values': workload_values or {}, 'capabilities': {'esignet': {'enabled': esignet}}}


def reference_kit_configuration(env_id, cluster_id=None, offline_fixture=False, config=None):
    """The configuration the reference input compilers take. The reference cannot use kit_configuration, which keeps the
    reference's configuration a reviewed private input; this is the explicit, config-derived form for a rebuild. The
    cluster id is the Rancher cluster id and exists only after the Rancher stage, so it stays None until then. eSignet
    is off, as for the MOSIP applications stage that precedes it. MOSIP pre-registration CAPTCHA follows the environment's
    mosip_captcha setting (off unless declared on)."""
    env = environment(env_id, config)
    if env['profile'] != 'rdi-reference':
        raise ValueError('reference_kit_configuration is for the reference profile')
    return {'profile': env['profile'], 'environment': env['id'], 'domain': env['domain'], 'cluster_id': cluster_id,
            'offline_fixture': bool(offline_fixture), 'workload_values': {},
            'capabilities': {'esignet': {'enabled': False}, 'mosip_captcha': {'enabled': env['mosip_captcha']}}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=CONFIG)
    args = parser.parse_args()
    config = load(args.config)
    problems = check(config)
    print(json.dumps({'problems': problems, 'environments': {i: environment(i, config) for i in config['environments']} if not problems else None}, indent=1))
    raise SystemExit(1 if problems else 0)


if __name__ == '__main__':
    main()

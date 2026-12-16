"""Reviewed full-reference capacity and retained-disk EC2 lifecycle.

Uses the existing SavedPlan command path and environment guard. Application/data
recovery is verified separately by the staged smoke checks after resume.
"""
import json
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

from foundation_runner import machine_changes, verify_private_source
from public_entry_plan import kit_profile
from reference_cluster import verify_inventory
from reference_runtime import SavedPlan, assert_plan, next_read_phase, read_bound

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import ROLE_PREFIX, dns_records, load, public_identity, reference_identity, selected_public_applications, shared_identifiers

REF = reference_identity()


def publishes(environment):
    """Whether this environment selected public access. Several may; an operation acts only on the one it was started for."""
    return bool(environment in load()['environments'] and selected_public_applications(environment))


def verify_opaque_attach_inputs(plan, inputs):
    """An unknown group set is only considered for a plan made from the reviewed inputs; live membership is checked at apply."""
    if any(plan.get('variables', {}).get(key, {}).get('value') != value for key, value in inputs.items()):
        raise ValueError('Opaque attachment plan variables differ from reviewed inputs')
    return True


def is_opaque_attach(plan, scope):
    address = f'module.foundation[0].aws_instance.host["{scope["environment"]}-main-support-1"]'
    rows = [row for row in plan.get('resource_changes', []) if row.get('address') == address]
    if len(rows) != 1:
        return False
    change = rows[0].get('change', {})
    return (isinstance(change.get('after'), dict) and change['after'].get('vpc_security_group_ids') is None and
            change.get('after_unknown', {}).get('vpc_security_group_ids') is True)


def validate_capacity(plan, addresses, disposal=False, reapply=False):
    rows = [r for r in plan['resource_changes'] if r.get('mode') == 'managed']
    if {r['address'] for r in rows} != set(addresses) or len(rows) != len(addresses):
        raise ValueError('Capacity owners differ from exact review')
    entry_rows = [row for row in rows if row['address'].startswith('module.public_entry.')]
    if entry_rows:
        if not disposal:
            raise ValueError('Public entry capacity requires a dedicated lifecycle review')
        # A full teardown may delete a closed entry only; published ingress and aliases must be removed first.
        from public_entry_plan import validate_teardown_rows
        owned_dns = dns_records(REF['id'])
        validate_teardown_rows(entry_rows, REF['id'], owned_dns['zone_id'] if owned_dns else None)
    if disposal:
        return assert_plan(plan, addresses, True)
    expected = {'aws_instance': 11, 'aws_ebs_volume': 4, 'aws_volume_attachment': 4,
                'aws_key_pair': 1, 'aws_security_group': 1}
    if plan.get('errored') or plan.get('complete') is False:
        raise ValueError('Incomplete capacity plan')
    owned_dns = dns_records(REF['id'])
    if owned_dns:
        expected['aws_route53_record'] = len(owned_dns['names'])
    changes = machine_changes(plan, reapply, expected=expected)
    if owned_dns:
        records = [row['change']['after'] for row in changes if row['type'] == 'aws_route53_record']
        if ({(r['name'] or '').rstrip('.') for r in records} != owned_dns['names']
                or any(r['type'] != 'A' or r['zone_id'] != owned_dns['zone_id'] or r['ttl'] != 60 for r in records)):
            raise ValueError('DNS records differ from the environment\'s configured names, zone and TTL')


def capacity_plan_inputs(r):
    """Verify the review bindings shared by capacity and public-entry plans."""
    if not r.get('bound_files'):
        raise ValueError('Source/input binding required')
    bound = {str(Path(row['path']).absolute()) for row in r['bound_files']}
    required = [p for folder in ('terraform/layers/machines', 'terraform/modules/foundation-hosts',
                'terraform/modules/foundation-storage', 'terraform/modules/host-contract',
                'terraform/modules/environment-contract', 'terraform/modules/kit-environments',
                'terraform/modules/public-entry') for p in (KIT / folder).glob('*.tf')]
    required += [KIT / 'upstream-lock.json', KIT / 'terraform/layers/machines/.terraform.lock.hcl',
                 KIT / 'sandbox-kit.config.json', KIT / 'scripts/implementation/kit_environments.py',
                 KIT / 'scripts/operations/reference_capacity.py', KIT / 'scripts/operations/aws_capacity_preflight.py',
                 KIT / 'scripts/operations/public_entry_plan.py', KIT / 'scripts/operations/public_entry_inventory.py',
                 KIT / 'scripts/operations/public_entry_verify.py',
                 KIT / 'scripts/operations/reference_runtime.py', KIT / 'scripts/operations/destroy_guard.py',
                 KIT / 'scripts/operations/foundation_runner.py', KIT / 'scripts/operations/reference_stages.py',
                 KIT / '.github/workflows/sandbox-kit-reference-stages.yml']
    if not {str(p) for p in required}.issubset(bound):
        raise ValueError('Complete capacity source binding required')
    for row in r['bound_files']:
        read_bound(row['path'], row['sha256'], private=row['private'])
    read_bound(r['tfvars_path'], r['tfvars_sha256'])
    read_bound(r['plan_path'], r['plan_sha256'])
    plan = json.loads(read_bound(r['plan_json_path'], r['plan_json_sha256']))
    inputs = json.loads(read_bound(r['tfvars_path'], r['tfvars_sha256']))
    if any(plan.get('variables', {}).get(k, {}).get('value') != value for k, value in inputs.items()):
        raise ValueError('Plan variables differ from bound inputs')
    return plan, inputs


class CapacityPlan(SavedPlan):
    def verify(self):
        r = self.review
        if (r.get('approved') is not True or not r.get('authorization_id') or
                r.get('capacity_apply_allowed') is not True or r.get('capacity_lifecycle_authorized') is not None):
            raise ValueError('Explicit full capacity authorization required')
        plan, _ = capacity_plan_inputs(r)
        from reference_runtime import empty_disposal
        if not empty_disposal(r, plan):
            validate_capacity(plan, r['allowed_addresses'], r.get('disposal', False), r.get('reapply', False))


class PublicEntryPlan(SavedPlan):
    """Verify a dedicated public-entry review against its saved plan."""

    def verify(self):
        review = self.review
        if self.root.resolve() != KIT / 'terraform/layers/machines':
            raise ValueError('Public-entry plans must use the reviewed machines root')
        plan, inputs = capacity_plan_inputs(review)
        validate_public_entry_review(review, plan, inputs, require_approved=True)

    def apply(self, phase):
        if self.review.get('approved') is not True or not self.review.get('authorization_id'):
            raise ValueError('Dedicated public-entry approval required')
        raise ValueError('Public-entry apply requires its reviewed action executor')


def validate_public_entry_review(review, plan, inputs, *, require_approved):
    from public_entry_plan import validate_publication_change, validate_support_group_transition
    if ((require_approved and (review.get('approved') is not True or not review.get('authorization_id'))) or
            (not require_approved and review.get('approved') is not False) or
            review.get('capacity_apply_allowed') is not False or review.get('disposal')):
        raise ValueError('Dedicated public-entry approval state required')
    scope = review.get('public_entry_scope')
    if not isinstance(scope, dict) or not publishes(scope.get('environment')) or scope.get('domain') != public_identity(scope['environment'])['domain']:
        raise ValueError('Public-entry scope is not an environment that selects public access')
    config = inputs.get('configuration', {})
    if config.get('environment_id') != scope['environment'] or config.get('profile') not in ('rdi-reference', 'hackathon'):
        raise ValueError('Public-entry plan targets another environment or profile')
    addresses = [row['address'] for row in plan.get('resource_changes', []) if row.get('mode') == 'managed']
    if len(addresses) != len(set(addresses)) or set(addresses) != set(review.get('allowed_addresses', [])):
        raise ValueError('Public-entry plan owners differ from the review')
    action = review.get('public_entry_action')
    if action in ('prepare', 'publish', 'unpublish', 'destroy'):
        groups = scope.get('support_security_group_ids')
        if (not isinstance(groups, list) or not groups or len(groups) != len(set(groups)) or
                any(not isinstance(group, str) or not re.fullmatch(r'sg-(?:[0-9a-f]{8}|[0-9a-f]{17})', group) for group in groups)):
            raise ValueError('Public-entry review requires the retained Main support security groups')
    entry = inputs.get('public_entry')
    if action == 'smoke-create':
        if (inputs.get('foundation') is not None or entry != {
                'public_subnet_ids': scope.get('subnet_ids'), 'publish_dns': True,
                'smoke_source_cidr': scope.get('smoke_source_cidr'), 'vpc_id': scope.get('vpc_id')}):
            raise ValueError('Smoke inputs differ from the reviewed network and source')
        from public_entry_plan import validate_smoke_prepare
        validate_smoke_prepare(plan, **scope)
    elif action == 'smoke-cleanup':
        if inputs.get('foundation') is not None or entry is not None:
            raise ValueError('Smoke cleanup requires removal of the temporary entry and no foundation')
        from public_entry_plan import validate_smoke_destroy
        validate_smoke_destroy(plan, **scope)
    elif action == 'prepare':
        if inputs.get('foundation', {}).get('vpc_id') != scope.get('vpc_id'):
            raise ValueError('Public-entry plan VPC differs from the review')
        source = scope.get('smoke_source_cidr')
        if entry != {'public_subnet_ids': scope.get('subnet_ids'), 'publish_dns': False,
                     'smoke_source_cidr': source} or bool(source) != (action == 'smoke-create'):
            raise ValueError('Entry inputs differ from the reviewed source and subnets')
        opaque = is_opaque_attach(plan, scope)
        inputs_match = verify_opaque_attach_inputs(plan, inputs) if opaque else False
        validate_support_group_transition(plan, action='prepare', scope=scope, opaque_attach_inputs_match=inputs_match)
    elif action == 'destroy':
        if inputs.get('foundation', {}).get('vpc_id') != scope.get('vpc_id') or entry is not None:
            raise ValueError('Entry removal inputs differ from the reviewed scope')
        dns = dns_records(scope['environment'])
        if not dns or scope.get('public_zone_id') != dns['zone_id']:
            raise ValueError('Public-entry DNS zone differs from the registered zone')
        validate_support_group_transition(plan, action='destroy', scope=scope)
    elif action in ('publish', 'unpublish'):
        if inputs.get('foundation', {}).get('vpc_id') != scope.get('vpc_id'):
            raise ValueError('Public-entry plan VPC differs from the review')
        dns = dns_records(scope['environment'])
        if not dns or scope.get('public_zone_id') != dns['zone_id']:
            raise ValueError('Public-entry DNS zone differs from the registered zone')
        if not isinstance(entry, dict) or entry.get('public_subnet_ids') != scope.get('subnet_ids') or (
                entry.get('publish_dns') is not (action == 'publish') or entry.get('smoke_source_cidr') is not None):
            raise ValueError('Publication inputs differ from the reviewed DNS action')
        validate_publication_change(plan, action, **scope)
    else:
        raise ValueError('Unsupported public-entry review action')


def aws(commands, phase, *args):
    return json.loads(commands.invoke(phase, ['aws', '--profile', REF['profile'], '--region', REF['region'],
                                             '--no-cli-pager', *args]) or b'{}')


def verify_publication_register_image(review, commands):
    """Read the live register Deployment using tools bound by the publication review."""
    from public_access_routes import require_reviewed_register_deployment

    register = review.get('public_entry_register')
    if not isinstance(register, dict) or set(register) != {'kubectl', 'kubeconfig'}:
        raise ValueError('Publication requires reviewed register Kubernetes access')
    files = {row['path']: row for row in review.get('bound_files', [])}
    for key in ('kubectl', 'kubeconfig'):
        path = register[key]
        item = files.get(path)
        if item is None or item.get('private') is not (key == 'kubeconfig'):
            raise ValueError('Publication register Kubernetes files are not correctly bound')
        read_bound(path, item['sha256'], private=item['private'])
    route_policy = str(KIT / 'scripts/operations/public_access_routes.py')
    if route_policy not in files:
        raise ValueError('Publication requires the reviewed public route policy')
    payload = commands.invoke('public-entry-register-deployment', [
        register['kubectl'], '--kubeconfig', register['kubeconfig'], '--request-timeout=15s',
        '--namespace', 'register-id', 'get', 'deployment', 'register-id', '-o', 'json',
    ], timeout=25)
    require_reviewed_register_deployment(json.loads(payload), commands.environment)
    return {'register_deployment_verified': True}


def verify_live_publication_target(plan, review, commands, *, attempts=12, sleep=time.sleep):
    """Check the exact prepared AWS resources from the decoded publication plan."""
    from public_entry_plan import PREFIX
    from public_entry_verify import observe_prepared, verify_prepared

    reviewed = review['public_entry_scope']
    rows = {row['address']: row for row in plan['resource_changes'] if row.get('mode') == 'managed'}

    def entry(address, field):
        return rows[PREFIX + address]['change']['before'][field]

    try:
        hosts = [row['change']['before']['id'] for address, row in rows.items()
                 if address.startswith('module.foundation[0].aws_instance.host[')]
        count = 11 if kit_profile(reviewed['environment']) == 'rdi-reference' else 2   # the RDI topology, or the two-host selection layout
        if len(hosts) != count or len(set(hosts)) != count or reviewed['support_id'] not in hosts:
            raise ValueError('Publication requires the complete retained host inventory')
        scope = {
            **reviewed,
            'account': public_identity(reviewed['environment'])['account'],
            'region': public_identity(reviewed['environment'])['region'],
            'public_subnet_ids': reviewed['subnet_ids'],
            'host_ids': hosts,
            'entry_security_group_id': entry('aws_security_group.entry[0]', 'id'),
            'target_security_group_id': entry('aws_security_group.target[0]', 'id'),
            'load_balancer_arn': entry('aws_lb.entry[0]', 'arn'),
            'target_group_arn': entry('aws_lb_target_group.entry[0]', 'arn'),
        }
    except (KeyError, TypeError):
        raise ValueError('Prepared public-entry resource identifiers are missing from the plan') from None

    reads = 0

    def read(*args):
        nonlocal reads
        reads += 1
        return aws(commands, f'public-entry-live-read-{reads}', *args, '--output', 'json')

    # A newly registered target stays "initial" for a short while, so a failed read is repeated before anything is removed.
    for attempt in range(attempts):
        try:
            return verify_prepared(observe_prepared(scope, read), scope)
        except ValueError:
            if attempt + 1 == attempts:
                raise
            sleep(10)


def _publication_ssh(review):
    """SSH to Main support using only the files bound by the publication review."""
    import ipaddress

    scope = review['public_entry_scope']
    binding = review.get('public_entry_ssh')
    if not isinstance(binding, dict) or set(binding) != {'key', 'known_hosts'}:
        raise ValueError('Publication requires reviewed SSH materials for the isolated listener')
    files = {item['path']: item for item in review.get('bound_files', [])}
    for path in binding.values():
        item = files.get(path)
        if item is None or item.get('private') is not True:
            raise ValueError('Publication SSH material is not bound as a private file')
        read_bound(path, item['sha256'])
    address = str(ipaddress.IPv4Address(scope['support_ip']))
    instance = scope['support_id']
    if not re.fullmatch(r'i-[0-9a-f]{17}', instance):
        raise ValueError('Publication requires the reviewed Main support instance ID')
    return [
        'ssh', '-F', '/dev/null', '-i', binding['key'], '-o', 'IdentitiesOnly=yes',
        '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
        '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'UserKnownHostsFile=' + binding['known_hosts'],
        '-o', 'HostKeyAlias=' + instance, '-o', 'ConnectTimeout=10', 'ubuntu@' + address,
    ], address


def _reviewed_public_servers(environment, address):
    from public_access_routes import render_public_servers
    return render_public_servers(public_identity(environment)['domain'], address, selected_public_applications(environment))


def sync_isolated_listener(review, commands):
    """Bring the public listener on an already-deployed Main support up to the reviewed route policy.

    Hosts write NGINX only at bootstrap, so a later route change, or a listener a host was bootstrapped without, is
    applied here. Only the public server blocks are replaced (or added, with the larger server-name table the listener
    needs); the private configuration around them is kept. `nginx -t` must pass before the file is swapped, and the
    private HTTPS entry must still answer after the reload, or the previous file is restored.
    """
    ssh, address = _publication_ssh(review)
    wanted = _reviewed_public_servers(commands.environment, address)
    live = commands.invoke(next_read_phase(commands, 'public-entry-nginx-file'),
                           ssh + [shlex.join(['sudo', 'cat', '/etc/nginx/nginx.conf'])], timeout=40).decode()
    marker = '\n}\n\nstream {'
    start = live.find(wanted.split('\n        ssl_reject_handshake')[0])
    if start >= 0:
        end = live.find(marker, start)
        if end < 0:
            raise ValueError('The public listener on Main support cannot be located')
        updated = live[:start] + wanted + live[end:]
    else:
        # A host bootstrapped without a public listener: add it where the bootstrap would have put it.
        if live.count(marker) != 1 or live.count('http {') != 1 or 'server_names_hash_bucket_size 128;' not in live:
            raise ValueError('The NGINX file on Main support differs from the pinned layout; deploy the hosts stage first')
        updated = live.replace('server_names_hash_bucket_size 128;', 'server_names_hash_bucket_size 512;', 1)
        updated = updated.replace(marker, '\n' + wanted + marker, 1)
    if updated == live:
        return False
    private = shlex.quote(f'iam.{public_identity(commands.environment)["domain"]}')
    resolve = shlex.quote(f'iam.{public_identity(commands.environment)["domain"]}:443:{address}')
    restore = ("sudo cp -p nginx.conf.kit-previous nginx.conf; sudo systemctl reload nginx; "
               "echo \"the previous NGINX file was restored (private HTTPS answered '$code')\" >&2; exit 1")
    # The private entry must answer again after the reload; a few tries absorb a slow reload. Any failure restores the previous file.
    check = ("ok=; for try in 1 2 3 4 5; do "
             f"code=$(curl -sk --max-time 10 -o /dev/null -w '%{{http_code}}' --resolve {resolve} https://{private}/ || true); "
             "case \"$code\" in 2??|3??|401|403|404) ok=1; break;; esac; sleep 3; done; "
             f"[ -n \"$ok\" ] || {{ {restore}; }}")
    script = ('set -e; cd /etc/nginx; sudo tee kit-candidate.conf >/dev/null; '
              'sudo nginx -t -c /etc/nginx/kit-candidate.conf; sudo cp -p nginx.conf nginx.conf.kit-previous; '
              'sudo mv kit-candidate.conf nginx.conf; '
              f'sudo systemctl reload nginx || {{ {restore}; }}; ' + check)
    commands.invoke(next_read_phase(commands, 'public-entry-nginx-update'), ssh + [script],
                    input=updated.encode(), timeout=60)
    return True


def verify_isolated_listener(review, commands):
    """Check the candidate listener from Main support without opening ingress."""
    from urllib.parse import urlencode

    ssh, address = _publication_ssh(review)
    register, iam = (f'{label}.{public_identity(commands.environment)["domain"]}' for label in ('register', 'iam'))
    auth = '/auth/realms/register-id/protocol/openid-connect/auth?' + urlencode({
        'client_id': 'register-id', 'response_type': 'code', 'scope': 'openid',
        'redirect_uri': f'https://{register}/api/login/callback',
        'code_challenge': 'a' * 43, 'code_challenge_method': 'S256',
    })
    checks = (
        (register, '/', b'200'),
        (register, '/desk', b'200'),
        (register, '/api/staff', b'401'),
        (iam, auth, b'200'),
        (iam, '/auth/admin/master/console/', b'404'),
    )
    for number, (host, path, expected) in enumerate(checks, 1):
        curl = ['curl', '--disable', '--noproxy', '*', '--silent', '--show-error', '--max-time', '12',
                '--connect-to', f'{host}:443:{address}:8443', '--output', '/dev/null',
                '--write-out', '%{http_code}', '--', f'https://{host}{path}']
        status = commands.invoke(next_read_phase(commands, f'public-entry-isolated-https-{number}'), ssh + [shlex.join(curl)], timeout=25)
        if status.strip() != expected:
            raise ValueError('The isolated listener differs from the reviewed route policy '
                             f'(check {number} expected HTTP {expected.decode()}, got {status.decode("ascii", "replace").strip()[:3]})')
    # The live configuration must be exactly the reviewed rendering: the two named hosts, the rejecting default server, no other
    # listener on the isolated port, and the private 443 listener still present. `nginx -T` also fails on an invalid configuration.
    from public_entry_verify import verify_listener_dump
    dump = commands.invoke(next_read_phase(commands, 'public-entry-nginx-config'), ssh + [shlex.join(['sudo', 'nginx', '-T'])], timeout=40)
    checked = verify_listener_dump(dump.decode('utf-8', 'replace'), _reviewed_public_servers(commands.environment, address))
    return {'isolated_listener_verified': True, 'live_listener_matches_review': True,
            'private_configuration_sha256': checked['private_configuration_sha256']}


def verify_private_name_resolution(review, commands, *, attempts=6, sleep=time.sleep):
    """From inside the VPC (on Main support), the two application names must resolve to Main support's private address.

    The VPN workflow adds its own hosts entries before probing, so only this check proves that the Route 53 private zones
    answer for register and iam inside the VPC.
    """
    ssh, address = _publication_ssh(review)
    names = [f'{label}.{public_identity(commands.environment)["domain"]}' for label in ('register', 'iam')]
    for attempt in range(attempts):
        found = {}
        for name in names:
            out = commands.invoke(next_read_phase(commands, 'public-entry-private-dns'),
                                  ssh + [shlex.join(['getent', 'ahostsv4', name])], timeout=30).decode()
            found[name] = {line.split()[0] for line in out.splitlines() if line.split()}
        if all(addresses == {address} for addresses in found.values()):
            return {'vpc_dns_resolves_privately': True, 'vpc_dns_names': names}
        if attempt + 1 < attempts:
            sleep(10)
    raise ValueError('The application names do not resolve to Main support inside the VPC')


def publish_entry(plan, commands):
    """Apply only after the reviewed plan, private path and candidate listener pass."""
    review = plan.review
    if review.get('public_entry_action') != 'publish' or not publishes(commands.environment):
        raise ValueError('Publish requires the reviewed environment guard')
    decoded = plan.verify_binary('public-entry-publish')
    verify_live_publication_target(decoded, review, commands)
    verify_publication_register_image(review, commands)
    before = verify_isolated_listener(review, commands)
    SavedPlan.apply(plan, 'public-entry-publish-apply')
    after = verify_isolated_listener(review, commands)
    if before['private_configuration_sha256'] != after['private_configuration_sha256']:
        raise ValueError('The private NGINX configuration changed during publication')
    names = verify_private_name_resolution(review, commands)
    return {'public_entry_action': 'publish', 'publication_applied': True, 'runtime_accepted': False, **names}


def unpublish_entry(plan, commands):
    """Apply a reviewed rollback after confirming its public records and rule live."""
    from public_entry_plan import PREFIX

    review = plan.review
    if review.get('public_entry_action') != 'unpublish' or not publishes(commands.environment):
        raise ValueError('Unpublish requires the reviewed environment guard')
    decoded = plan.verify_binary('public-entry-unpublish')
    scope = review['public_entry_scope']
    rows = {row['address']: row['change']['before'] for row in decoded['resource_changes']
            if row.get('mode') == 'managed' and row['address'].startswith(PREFIX)}
    ingress = rows[PREFIX + 'aws_vpc_security_group_ingress_rule.entry_https[0]']
    rule_id = ingress['security_group_rule_id']
    group_id = ingress['security_group_id']
    if not re.fullmatch(r'sgr-[0-9a-f]{17}', rule_id) or not re.fullmatch(r'sg-[0-9a-f]{17}', group_id):
        raise ValueError('Unpublish requires concrete reviewed security rule and group IDs')

    identity = aws(commands, 'public-entry-unpublish-identity', 'sts', 'get-caller-identity')
    role_prefix = f"arn:aws:sts::{public_identity(commands.environment)['account']}:assumed-role/{ROLE_PREFIX}-env-{commands.environment}/"
    if identity.get('Account') != public_identity(commands.environment)['account'] or not identity.get('Arn', '').startswith(role_prefix):
        raise ValueError('Unpublish must run through the registered environment role')
    names = {f'{label}.{scope["domain"]}' for label in ('register', 'iam')}

    def read_records(phase):
        records = aws(commands, phase, 'route53', 'list-resource-record-sets',
                      '--hosted-zone-id', scope['public_zone_id'], '--output', 'json')
        if records.get('IsTruncated') or records.get('NextToken') or not isinstance(records.get('ResourceRecordSets'), list):
            raise ValueError('Unpublish could not read the complete DNS record set')
        return [record for record in records['ResourceRecordSets'] if record['Name'].lower().rstrip('.') in names]

    def read_rules(phase):
        rules = aws(commands, phase, 'ec2', 'describe-security-group-rules', '--filters',
                    'Name=group-id,Values=' + group_id, '--output', 'json')
        if rules.get('NextToken') or not isinstance(rules.get('SecurityGroupRules'), list):
            raise ValueError('Unpublish could not read the complete security group rules')
        return [rule for rule in rules['SecurityGroupRules'] if rule.get('IsEgress') is False]

    records = read_records('public-entry-unpublish-dns-before')
    if len(records) != len(names):
        raise ValueError('Public aliases differ from the reviewed rollback')
    for record in records:
        name = record['Name'].lower().rstrip('.')
        expected = rows[PREFIX + f'aws_route53_record.public["{name}"]']['alias'][0]
        alias = record.get('AliasTarget', {})
        if (set(record) != {'Name', 'Type', 'AliasTarget'} or record.get('Type') != 'A' or
                alias.get('DNSName', '').lower().rstrip('.') != expected['name'].lower().rstrip('.') or
                alias.get('HostedZoneId') != expected['zone_id'] or alias.get('EvaluateTargetHealth') is not False):
            raise ValueError('Public aliases differ from the reviewed rollback')
    rules = read_rules('public-entry-unpublish-ingress-before')
    if len(rules) != 1 or not all(rules[0].get(key) == value for key, value in {
        'GroupId': group_id, 'SecurityGroupRuleId': rule_id, 'IpProtocol': 'tcp',
        'FromPort': 443, 'ToPort': 443, 'CidrIpv4': '0.0.0.0/0',
    }.items()):
        raise ValueError('Public ingress differs from the reviewed rollback')

    # SavedPlan applies the exact binary again under Commands' environment guard.
    SavedPlan.apply(plan, 'public-entry-unpublish-apply')
    remaining_rules = read_rules('public-entry-unpublish-ingress-after')
    remaining_records = read_records('public-entry-unpublish-dns-after')
    if remaining_rules or remaining_records:
        raise ValueError('Public ingress or DNS survived rollback')
    _require_no_private_entry_zones(commands, scope)
    return {'public_entry_action': 'unpublish', 'public_ingress': False, 'public_dns': False}


def _detach_entry_group(decoded, commands, scope):
    """Detach the entry group before the apply: Terraform deletes the group before it updates the instance."""
    address = f'module.foundation[0].aws_instance.host["{scope["environment"]}-main-support-1"]'
    for row in decoded['resource_changes']:
        if row.get('address') == address and row['change']['actions'] == ['update']:
            interface = row['change']['before'].get('primary_network_interface_id') or ''
            if not re.fullmatch(r'eni-(?:[0-9a-f]{8}|[0-9a-f]{17})', interface):
                raise ValueError('Main support primary interface is unavailable')
            commands.invoke('public-entry-detach-target-group', [
                'aws', '--profile', public_identity(commands.environment)['profile'], '--region', public_identity(commands.environment)['region'], '--no-cli-pager', 'ec2',
                'modify-network-interface-attribute', '--network-interface-id', interface,
                '--groups', *row['change']['after']['vpc_security_group_ids']])


def destroy_entry(plan, commands):
    """Delete the whole prepared or published production entry, then confirm that no entry resource or public alias remains."""
    review = plan.review
    scope = review.get('public_entry_scope') or {}
    if (not publishes(commands.environment) or review.get('public_entry_action') != 'destroy' or
            not review.get('approved') or not review.get('authorization_id')):
        raise ValueError('Entry removal requires its dedicated reviewed authorization')
    decoded = plan.verify_binary('public-entry-destroy')
    validate_public_entry_review(review, decoded, json.loads(read_bound(review['tfvars_path'], review['tfvars_sha256'])), require_approved=True)
    _verify_smoke_role(commands)
    rows = [row for row in decoded.get('resource_changes', [])
            if row.get('mode') == 'managed' and row['address'].startswith('module.public_entry.')]
    if not rows:
        _smoke_entry_inventory(commands, scope, required=False, production=True)
        _smoke_dns_inventory(commands, scope, expected_names=set())
        _require_no_private_entry_zones(commands, scope)
        return {'public_entry_action': 'destroy', 'entry_removed': True, 'already_absent': True, 'public_dns': False}
    _detach_entry_group(decoded, commands, scope)
    SavedPlan.apply(plan, 'public-entry-destroy-apply')
    _smoke_entry_inventory(commands, scope, required=False, production=True)
    _smoke_dns_inventory(commands, scope, expected_names=set())
    _require_no_private_entry_zones(commands, scope)
    return {'public_entry_action': 'destroy', 'entry_removed': True, 'already_absent': False, 'public_dns': False}


def _public_entry_name(environment):
    import hashlib
    return 'sbk-public-' + hashlib.sha256(environment.encode()).hexdigest()[:12]


def verify_support_group_membership(commands, scope, expected):
    """Check the reviewed instance and primary ENI have exactly the expected groups."""
    result = aws(commands, next_read_phase(commands, 'public-entry-support-instance-read'), 'ec2',
                 'describe-instances', '--instance-ids', scope['support_id'], '--output', 'json')
    if result.get('NextToken') or not isinstance(result.get('Reservations'), list):
        raise ValueError('Main support inventory is incomplete')
    instances = [item for reservation in result['Reservations'] for item in reservation.get('Instances', [])]
    if len(instances) != 1:
        raise ValueError('Main support instance is unavailable')
    instance = instances[0]
    interfaces = [item for item in instance.get('NetworkInterfaces', [])
                  if item.get('Attachment', {}).get('DeviceIndex') == 0]
    groups = [item.get('GroupId') for item in instance.get('SecurityGroups', [])]
    if (instance.get('InstanceId') != scope['support_id'] or instance.get('PrivateIpAddress') != scope['support_ip'] or
            instance.get('VpcId') != scope['vpc_id'] or instance.get('State', {}).get('Name') != 'running' or
            instance.get('PublicIpAddress') or len(interfaces) != 1 or len(groups) != len(set(groups)) or
            set(groups) != set(expected)):
        raise ValueError('Main support instance security groups differ from the reviewed membership')
    interface_id = interfaces[0].get('NetworkInterfaceId')
    if not isinstance(interface_id, str) or not re.fullmatch(r'eni-(?:[0-9a-f]{8}|[0-9a-f]{17})', interface_id):
        raise ValueError('Main support primary interface is unavailable')
    result = aws(commands, next_read_phase(commands, 'public-entry-support-eni-read'), 'ec2',
                 'describe-network-interfaces', '--network-interface-ids', interface_id, '--output', 'json')
    rows = result.get('NetworkInterfaces')
    if result.get('NextToken') or not isinstance(rows, list) or len(rows) != 1:
        raise ValueError('Main support primary interface inventory is incomplete')
    interface = rows[0]
    eni_groups = [item.get('GroupId') for item in interface.get('Groups', [])]
    if (interface.get('NetworkInterfaceId') != interface_id or interface.get('VpcId') != scope['vpc_id'] or
            interface.get('Attachment', {}).get('InstanceId') != scope['support_id'] or
            interface.get('Attachment', {}).get('DeviceIndex') != 0 or len(eni_groups) != len(set(eni_groups)) or
            set(eni_groups) != set(expected)):
        raise ValueError('Main support interface security groups differ from the reviewed membership')


def verify_prepared_support_groups(plan, commands, scope, *, attempts=7, sleep=time.sleep):
    """Bind the newly attached group to Terraform state and the reviewed AWS identity."""
    expected_tags = {'KitEnvironment': scope['environment'], 'KitSharedBase': scope['shared_base'],
                     'KitProfile': kit_profile(scope['environment']), 'ManagedBy': 'mosip-sandbox-kit',
                     'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': scope['environment'] + '-sandbox-kit'}
    baseline = scope['support_security_group_ids']
    for attempt in range(attempts):
        try:
            raw = commands.invoke(next_read_phase(commands, 'public-entry-prepared-target-state'), [
                'terraform', '-chdir=' + str(plan.root), 'state', 'show', '-no-color',
                'module.public_entry.aws_security_group.target[0]'])
            matches = re.findall(r'^\s*id\s*=\s*"(sg-(?:[0-9a-f]{8}|[0-9a-f]{17}))"\s*$', raw.decode(), re.M)
            if len(matches) != 1:
                raise ValueError('Prepared target security group is unavailable from Terraform state')
            if matches[0] in baseline:
                raise ValueError('Prepared target security group was already in the reviewed baseline')
            target = _smoke_security_group(commands, _public_entry_name(scope['environment']) + '-target', True)
            tags = {tag.get('Key'): tag.get('Value') for tag in target.get('Tags', [])}
            if (target.get('GroupId') != matches[0] or target.get('VpcId') != scope['vpc_id'] or
                    any(tags.get(key) != value for key, value in expected_tags.items())):
                raise ValueError('Prepared target security group differs from the reviewed state')
            verify_support_group_membership(commands, scope, baseline + matches)
            return
        except (ValueError, RuntimeError, subprocess.TimeoutExpired):
            # A stale or temporarily failed read after the apply must not start a removal by itself.
            if attempt + 1 == attempts:
                raise
            sleep(5)


def _require_no_private_entry_zones(commands, scope):
    result = aws(commands, next_read_phase(commands, 'public-entry-private-zone-read'), 'route53',
                 'list-hosted-zones', '--output', 'json')
    zones = result.get('HostedZones')
    if result.get('IsTruncated') or not isinstance(zones, list):
        raise ValueError('Private DNS zone inventory is incomplete')
    domain = scope['domain'].lower().rstrip('.')
    names = {domain, 'iam.' + domain, 'register.' + domain}
    if any(isinstance(zone, dict) and zone.get('Config', {}).get('PrivateZone') is True and
           str(zone.get('Name', '')).lower().rstrip('.') in names for zone in zones):
        raise ValueError('Private public-entry DNS zones remain')


def _smoke_security_group(commands, name, required):
    result = aws(commands, next_read_phase(commands, 'public-entry-smoke-sg-read'),
                 'ec2', 'describe-security-groups', '--filters',
                 'Name=tag:Name,Values=' + name, 'Name=tag:KitEnvironment,Values=' + commands.environment, '--output', 'json')
    groups = result.get('SecurityGroups')
    if (not isinstance(groups, list) or len(groups) > 1 or
            (required is True and len(groups) != 1) or (required is False and groups)):
        raise ValueError('Smoke entry security-group inventory differs from the reviewed lifecycle')
    return groups[0] if groups else None


def _smoke_entry_inventory(commands, scope, *, required, production=False):
    """Read the deterministic, environment-scoped DNS-free smoke footprint."""
    name = _public_entry_name(scope['environment'])
    lb_rows = aws(commands, next_read_phase(commands, 'public-entry-smoke-lb-read'), 'elbv2', 'describe-load-balancers', '--output', 'json').get('LoadBalancers')
    tg_rows = aws(commands, next_read_phase(commands, 'public-entry-smoke-tg-read'), 'elbv2', 'describe-target-groups', '--output', 'json').get('TargetGroups')
    if not isinstance(lb_rows, list) or not isinstance(tg_rows, list):
        raise ValueError('Smoke entry load-balancer inventory is incomplete')
    lbs = [row for row in lb_rows if row.get('LoadBalancerName') == name]
    tgs = [row for row in tg_rows if row.get('TargetGroupName') == name]
    if len(lbs) > 1 or len(tgs) > 1:
        raise ValueError('Smoke entry load-balancer resources differ from the reviewed lifecycle')
    entry_sg = _smoke_security_group(commands, name + '-entry', None)
    target_sg = _smoke_security_group(commands, name + '-target', None) if production else None
    present = bool(lbs or tgs or entry_sg or target_sg)
    if (required and not present) or (required is False and present):
        raise ValueError('Smoke entry resources differ from the reviewed lifecycle')
    return {'name': name, 'load_balancer': lbs[0] if lbs else None,
            'target_group': tgs[0] if tgs else None, 'entry_group': entry_sg}


def _smoke_cleanup_inventory_matches(inventory, aws_addresses):
    inventory_addresses = {'aws_lb.entry[0]', 'aws_lb_target_group.entry[0]', 'aws_security_group.entry[0]'}
    live_addresses = {address for key, address in (
        ('load_balancer', 'aws_lb.entry[0]'), ('target_group', 'aws_lb_target_group.entry[0]'),
        ('entry_group', 'aws_security_group.entry[0]')) if inventory[key] is not None}
    return live_addresses == aws_addresses & inventory_addresses


def _smoke_dns_inventory(commands, scope, *, expected_names, load_balancer=None, reject_wildcard=False):
    names = {f'{label}.{scope["domain"]}' for label in ('register', 'iam')}
    result = aws(commands, next_read_phase(commands, 'public-entry-smoke-dns-read'), 'route53',
                 'list-resource-record-sets', '--hosted-zone-id', scope['public_zone_id'], '--output', 'json')
    records = result.get('ResourceRecordSets')
    if result.get('IsTruncated') or not isinstance(records, list):
        raise ValueError('Smoke public DNS inventory is incomplete')
    if reject_wildcard:
        wildcard = f'*.{scope["domain"]}'.lower()
        actual_names = {str(row.get('Name', '')).lower().replace(r'\052', '*').rstrip('.')
                        for row in records if isinstance(row, dict)}
        if wildcard in actual_names:
            raise ValueError('Smoke public DNS refuses to override an environment wildcard record')
    rows = [row for row in records if row.get('Name', '').lower().rstrip('.') in names]
    if not expected_names:
        if rows:
            raise ValueError('Smoke public DNS names already exist and will not be replaced')
        return []
    if (not isinstance(load_balancer, dict) or
            {row.get('Name', '').lower().rstrip('.') for row in rows} != set(expected_names)):
        raise ValueError('Smoke public DNS aliases differ from the reviewed create')
    for row in rows:
        alias = row.get('AliasTarget', {})
        if (set(row) != {'Name', 'Type', 'AliasTarget'} or row.get('Type') != 'A' or
                alias.get('DNSName', '').lower().rstrip('.') != load_balancer.get('DNSName', '').lower().rstrip('.') or
                alias.get('HostedZoneId') != load_balancer.get('CanonicalHostedZoneId') or
                alias.get('EvaluateTargetHealth') is not False):
            raise ValueError('Smoke public DNS alias differs from the reviewed NLB')
    return rows


def _verify_smoke_role(commands):
    identity = aws(commands, next_read_phase(commands, 'public-entry-smoke-identity'), 'sts', 'get-caller-identity')
    prefix = f"arn:aws:sts::{public_identity(commands.environment)['account']}:assumed-role/{ROLE_PREFIX}-env-{commands.environment}/"
    if identity.get('Account') != public_identity(commands.environment)['account'] or not identity.get('Arn', '').startswith(prefix):
        raise ValueError('Smoke entry must run through the registered environment role')


def create_smoke_entry(plan, commands):
    """Create source-restricted NLB and temporary aliases with no registered backend."""
    review = plan.review
    scope = review.get('public_entry_scope') or {}
    if (not publishes(commands.environment) or review.get('public_entry_action') != 'smoke-create' or
            not review.get('approved') or not review.get('authorization_id')):
        raise ValueError('Smoke create requires its dedicated reviewed authorization')
    decoded = plan.verify_binary('public-entry-smoke-create')
    validate_public_entry_review(review, decoded, json.loads(read_bound(review['tfvars_path'], review['tfvars_sha256'])), require_approved=True)
    _verify_smoke_role(commands)
    _smoke_entry_inventory(commands, scope, required=False)
    _smoke_dns_inventory(commands, scope, expected_names=set(), reject_wildcard=True)
    SavedPlan.apply(plan, 'public-entry-smoke-create-apply')

    inventory = _smoke_entry_inventory(commands, scope, required=True)
    lb, tg, entry_sg = inventory['load_balancer'], inventory['target_group'], inventory['entry_group']
    if (lb.get('Scheme') != 'internet-facing' or lb.get('Type') != 'network' or
            lb.get('State', {}).get('Code') != 'active' or not lb.get('DNSName') or
            lb.get('VpcId') != scope['vpc_id'] or
            {row.get('SubnetId') for row in lb.get('AvailabilityZones', [])} != set(scope['subnet_ids']) or
            entry_sg.get('GroupId') not in lb.get('SecurityGroups', []) or
            tg.get('Protocol') != 'TCP' or tg.get('Port') != 8443 or tg.get('VpcId') != scope['vpc_id']):
        raise ValueError('Smoke entry listener differs from the reviewed HTTPS-only scope')
    listeners = aws(commands, next_read_phase(commands, 'public-entry-smoke-listener-read'), 'elbv2', 'describe-listeners',
                    '--load-balancer-arn', lb['LoadBalancerArn'], '--output', 'json').get('Listeners')
    if not isinstance(listeners, list) or len(listeners) != 1 or listeners[0].get('Protocol') != 'TCP' or listeners[0].get('Port') != 443:
        raise ValueError('Smoke entry must have exactly one reviewed TCP 443 listener')
    actions = listeners[0].get('DefaultActions', [])
    if len(actions) != 1 or actions[0].get('Type') != 'forward' or actions[0].get('TargetGroupArn') != tg['TargetGroupArn']:
        raise ValueError('Smoke listener target differs from the reviewed target group')
    health = aws(commands, next_read_phase(commands, 'public-entry-smoke-target-health'), 'elbv2', 'describe-target-health',
                  '--target-group-arn', tg['TargetGroupArn'], '--output', 'json').get('TargetHealthDescriptions')
    if not isinstance(health, list) or health:
        raise ValueError('Permission smoke target group must have no registered targets')
    ingress = aws(commands, next_read_phase(commands, 'public-entry-smoke-ingress-read'), 'ec2', 'describe-security-group-rules', '--filters',
                  'Name=group-id,Values=' + entry_sg['GroupId'], '--output', 'json').get('SecurityGroupRules')
    source = scope.get('smoke_source_cidr')
    if (not isinstance(ingress, list) or len(ingress) != 1 or not all(ingress[0].get(key) == value for key, value in {
            'GroupId': entry_sg['GroupId'], 'IsEgress': False, 'IpProtocol': 'tcp', 'FromPort': 443,
            'ToPort': 443, 'CidrIpv4': source}.items())):
        raise ValueError('Smoke entry ingress differs from the reviewed /32 source')
    if entry_sg.get('VpcId') != scope['vpc_id']:
        raise ValueError('Smoke entry security group differs from the reviewed VPC')
    if (entry_sg.get('IpPermissionsEgress') or
            len(entry_sg.get('IpPermissions', [])) != 1 or
            entry_sg['IpPermissions'][0].get('IpProtocol') != 'tcp' or
            entry_sg['IpPermissions'][0].get('FromPort') != 443 or
            entry_sg['IpPermissions'][0].get('ToPort') != 443 or
            entry_sg['IpPermissions'][0].get('IpRanges') != [{'CidrIp': source}]):
        raise ValueError('Smoke entry security group differs from the reviewed /32')
    _smoke_dns_inventory(commands, scope, expected_names={f'{label}.{scope["domain"]}' for label in ('register', 'iam')},
                         load_balancer=lb, reject_wildcard=True)
    return {'public_entry_action': 'smoke-create', 'smoke_entry_created': True,
            'source_restriction_verified': True, 'empty_target_group_verified': True, 'public_dns': True}


def cleanup_smoke_entry(plan, commands):
    """Delete only the reviewed, source-restricted smoke entry and aliases."""
    from public_entry_plan import PREFIX, SMOKE_INGRESS

    review = plan.review
    scope = review.get('public_entry_scope') or {}
    if (not publishes(commands.environment) or review.get('public_entry_action') != 'smoke-cleanup' or
            not review.get('approved') or not review.get('authorization_id')):
        raise ValueError('Smoke cleanup requires its dedicated reviewed authorization')
    decoded = plan.verify_binary('public-entry-smoke-cleanup')
    validate_public_entry_review(review, decoded, json.loads(read_bound(review['tfvars_path'], review['tfvars_sha256'])), require_approved=True)
    rows = {row['address']: row for row in decoded.get('resource_changes', []) if row.get('mode') == 'managed'}
    _verify_smoke_role(commands)
    aws_addresses = {address.removeprefix(PREFIX) for address in rows
                     if address.startswith(PREFIX) and address.removeprefix(PREFIX) != 'terraform_data.scope[0]'}
    inventory = _smoke_entry_inventory(commands, scope, required=bool(aws_addresses))
    if not rows:
        _smoke_dns_inventory(commands, scope, expected_names=set())
        return {'public_entry_action': 'smoke-cleanup', 'smoke_entry_removed': True,
                'already_absent': True, 'public_dns': False}
    if not _smoke_cleanup_inventory_matches(inventory, aws_addresses):
        raise ValueError('Smoke cleanup plan does not match the live partial resource inventory')
    expected = {
        'aws_lb.entry[0]': inventory['load_balancer'].get('LoadBalancerArn') if inventory['load_balancer'] else None,
        'aws_lb_target_group.entry[0]': inventory['target_group'].get('TargetGroupArn') if inventory['target_group'] else None,
        'aws_security_group.entry[0]': inventory['entry_group'].get('GroupId') if inventory['entry_group'] else None,
    }
    for address, live_id in expected.items():
        if address not in aws_addresses:
            continue
        prior = rows[PREFIX + address]['change']['before']
        # EC2 returns GroupId while ELB returns ARNs for both resource types.
        planned_id = prior.get('id' if address == 'aws_security_group.entry[0]' else 'arn')
        if not live_id or not planned_id or planned_id != live_id:
            raise ValueError('Smoke cleanup plan does not match the live scoped resource')
    if inventory['load_balancer'] and (inventory['load_balancer'].get('Scheme') != 'internet-facing' or
            inventory['load_balancer'].get('Type') != 'network' or
            inventory['load_balancer'].get('VpcId') != scope['vpc_id'] or
            {row.get('SubnetId') for row in inventory['load_balancer'].get('AvailabilityZones', [])} != set(scope['subnet_ids'])):
        raise ValueError('Smoke cleanup found resources outside the reviewed VPC and /32')
    if inventory['entry_group']:
        permissions = inventory['entry_group'].get('IpPermissions', [])
        has_rule = SMOKE_INGRESS in aws_addresses
        if (inventory['entry_group'].get('VpcId') != scope['vpc_id'] or
                inventory['entry_group'].get('IpPermissionsEgress') or
                (has_rule and (len(permissions) != 1 or permissions[0].get('IpRanges') != [{'CidrIp': scope['smoke_source_cidr']}])) or
                (not has_rule and permissions)):
            raise ValueError('Smoke cleanup found security-group ingress outside the reviewed /32')
    if SMOKE_INGRESS in aws_addresses:
        ingress = aws(commands, next_read_phase(commands, 'public-entry-smoke-cleanup-ingress-before'),
                      'ec2', 'describe-security-group-rules', '--filters',
                      'Name=group-id,Values=' + inventory['entry_group']['GroupId'], '--output', 'json').get('SecurityGroupRules')
        if (not isinstance(ingress, list) or len(ingress) != 1 or
                ingress[0].get('CidrIpv4') != scope['smoke_source_cidr'] or
                ingress[0].get('IpProtocol') != 'tcp' or ingress[0].get('FromPort') != 443 or ingress[0].get('ToPort') != 443):
            raise ValueError('Smoke cleanup found ingress outside the reviewed /32')
    if 'aws_lb_listener.https[0]' in aws_addresses:
        listeners = aws(commands, next_read_phase(commands, 'public-entry-smoke-cleanup-listener-before'),
                        'elbv2', 'describe-listeners', '--load-balancer-arn', inventory['load_balancer']['LoadBalancerArn'],
                        '--output', 'json').get('Listeners')
        if (not isinstance(listeners, list) or len(listeners) != 1 or listeners[0].get('Protocol') != 'TCP' or
                listeners[0].get('Port') != 443 or not inventory['target_group'] or
                len(listeners[0].get('DefaultActions', [])) != 1 or
                listeners[0]['DefaultActions'][0].get('Type') != 'forward' or
                listeners[0]['DefaultActions'][0].get('TargetGroupArn') != inventory['target_group'].get('TargetGroupArn')):
            raise ValueError('Smoke cleanup listener differs from the reviewed partial entry')
    if inventory['target_group']:
        health = aws(commands, next_read_phase(commands, 'public-entry-smoke-cleanup-health-before'),
                     'elbv2', 'describe-target-health', '--target-group-arn', inventory['target_group']['TargetGroupArn'],
                     '--output', 'json').get('TargetHealthDescriptions')
        if not isinstance(health, list) or health:
            raise ValueError('Smoke cleanup target group must be empty')
    planned_dns = {address[len('aws_route53_record.public["'):-2] for address in aws_addresses
                   if address.startswith('aws_route53_record.public["') and address.endswith('"]')}
    _smoke_dns_inventory(commands, scope, expected_names=planned_dns,
                         load_balancer=inventory['load_balancer'])
    SavedPlan.apply(plan, 'public-entry-smoke-cleanup-apply')
    _smoke_entry_inventory(commands, scope, required=False)
    _smoke_dns_inventory(commands, scope, expected_names=set())
    return {'public_entry_action': 'smoke-cleanup', 'smoke_entry_removed': True,
            'already_absent': False, 'public_dns': False}


def capacity_stage(action, review, commands):
    if review.get('public_entry_action') is not None:
        if (review.get('public_entry_scope') or {}).get('environment') != commands.environment:
            raise ValueError('The public-entry review belongs to another environment')
        plan = PublicEntryPlan(commands, KIT / 'terraform/layers/machines', review)
        if action == 'deploy' or action == 'cleanup':
            if review['public_entry_action'] == 'smoke-create':
                if action != 'deploy':
                    raise ValueError('Smoke create requires the deploy action')
                return create_smoke_entry(plan, commands)
            if review['public_entry_action'] == 'smoke-cleanup':
                if action != 'cleanup':
                    raise ValueError('Smoke cleanup requires the cleanup action')
                return cleanup_smoke_entry(plan, commands)
            if review['public_entry_action'] == 'prepare':
                if action != 'deploy' or not publishes(commands.environment):
                    raise ValueError('Public-entry prepare requires deploy in the reviewed environment')
                decoded = plan.verify_binary('public-entry-prepare-precheck')
                scope = review['public_entry_scope']
                opaque = is_opaque_attach(decoded, scope)
                if opaque:
                    _verify_smoke_role(commands)
                    verify_support_group_membership(commands, scope, scope['support_security_group_ids'])
                SavedPlan.apply(plan, 'public-entry-prepare-apply')
                if opaque:
                    verify_prepared_support_groups(plan, commands, scope)
                return {'public_entry_action': 'prepare', 'entry_prepared': True,
                        'runtime_accepted': False}
            if review['public_entry_action'] == 'publish':
                if action != 'deploy':
                    raise ValueError('Public-entry publish requires the deploy action')
                return publish_entry(plan, commands)
            if review['public_entry_action'] == 'unpublish':
                if action != 'cleanup':
                    raise ValueError('Public-entry unpublish requires the cleanup action')
                return unpublish_entry(plan, commands)
            if review['public_entry_action'] == 'destroy':
                if action != 'cleanup':
                    raise ValueError('Public-entry removal requires the cleanup action')
                return destroy_entry(plan, commands)
        if action != 'verify':
            raise ValueError('Public-entry capacity cannot apply through the ordinary capacity stage')
        decoded = plan.verify_binary('public-entry-preflight')
        result = {'action': action, 'public_entry_action': review['public_entry_action'],
                  'capacity_applied': False, 'runtime_accepted': False}
        if review['public_entry_action'] == 'publish':
            # The listener comes first: the load balancer's health check on the private port only passes once the host listens there,
            # and a host bootstrapped without a public listener has none until it is installed here. Nothing is opened to the internet by it.
            result['public_listener_updated'] = sync_isolated_listener(review, commands)
            result['prepared_entry'] = verify_live_publication_target(decoded, review, commands)
            result.update(verify_publication_register_image(review, commands))
            result.update(verify_isolated_listener(review, commands))
        return result
    if action not in ('verify', 'deploy', 'reapply', 'cleanup'):
        raise ValueError('Unsupported capacity action')
    if bool(review.get('disposal')) != (action == 'cleanup') or bool(review.get('reapply')) != (action == 'reapply'):
        raise ValueError('Capacity review action mismatch')
    plan = CapacityPlan(commands, KIT / 'terraform/layers/machines', review)
    plan.verify_binary('capacity-preflight')
    config = json.loads(read_bound(review['tfvars_path'], review['tfvars_sha256']))
    access = aws(commands, 'access-read', 'ec2', 'describe-instances', '--filters',
                 'Name=tag:KitSharedBase,Values=' + shared_identifiers()['id'], 'Name=tag:KitRole,Values=wireguard',
                 'Name=instance-state-name,Values=running')
    verify_private_source(config, [i for r in access['Reservations'] for i in r['Instances']])
    if action in ('deploy', 'verify'):
        commands.invoke('capacity-permissions', [sys.executable, str(KIT / 'scripts/operations/aws_capacity_preflight.py'),
                        '--plan', review['plan_json_path'], '--profile', REF['profile'], '--region', REF['region']])
    if action != 'verify':
        plan.apply('capacity-' + action)
    if action in ('deploy', 'reapply'):
        raw = commands.invoke('capacity-inventory', ['terraform', '-chdir=' + str(plan.root),
                                                   'output', '-json', 'foundation_inventory'])
        verify_inventory(json.loads(raw))
        path = commands.work / 'foundation-inventory.json'
        path.write_bytes(raw); path.chmod(0o600)
    return {'action': action, 'capacity_applied': action != 'verify', 'runtime_accepted': False}


def lifecycle(action, review, commands):
    if action not in ('pause', 'resume') or review.get('approved') is not True or not review.get('authorization_id'):
        raise ValueError('Explicit lifecycle review required')
    if (review.get('action') != action or review.get('capacity_lifecycle_authorized') != action or
            review.get('capacity_apply_allowed') is not False):
        raise ValueError('Lifecycle scope mismatch')
    for row in review['bound_files']:
        read_bound(row['path'], row['sha256'], private=row['private'])
    inventory = review['inventory']
    hosts = verify_inventory(json.loads(read_bound(inventory['path'], inventory['sha256'])))
    ids = sorted(h['id'] for h in hosts.values())
    response = aws(commands, 'lifecycle-read', 'ec2', 'describe-instances', '--filters',
                   'Name=tag:KitEnvironment,Values=' + REF['id'], 'Name=instance-state-name,Values=pending,running,stopping,stopped')
    found = [i for r in response['Reservations'] for i in r['Instances']]
    if sorted(i['InstanceId'] for i in found) != ids:
        raise ValueError('Live workload inventory differs from review')
    disks = {}
    from profile_capacity import LIFECYCLE_STATES
    accepted = LIFECYCLE_STATES[action]
    states = {instance['InstanceId']: instance['State']['Name'] for instance in found}
    for instance in found:
        tags = {t['Key']: t['Value'] for t in instance.get('Tags', [])}
        if any(tags.get(k) != v for k, v in {'created-by-sandbox-kit': 'true',
                'sandbox-kit-environment': REF['label']}.items()) or instance['State']['Name'] not in accepted:
            raise ValueError('Lifecycle ownership/state mismatch')
        host = next(h for h in hosts.values() if h['id'] == instance['InstanceId'])
        if instance['PrivateIpAddress'] != host['private_ip'] or instance.get('PublicIpAddress'):
            raise ValueError('Lifecycle private address changed')
        disks[instance['InstanceId']] = sorted(b['Ebs']['VolumeId'] for b in instance['BlockDeviceMappings'])
    if disks != review['retained_volumes']:
        raise ValueError('Retained disk identities differ from review')
    # Resume support services first. No disk detach, delete or Terraform apply.
    groups = [ids] if action == 'pause' else [sorted(h['id'] for n,h in hosts.items() if '-support-' in n),
                                             sorted(h['id'] for n,h in hosts.items() if '-support-' not in n)]
    for index, group in enumerate(groups):
        operation = 'stop' if action == 'pause' else 'start'
        remaining = [i for i in group if states[i] == accepted[0]]
        if remaining:
            aws(commands, f'lifecycle-{index}', 'ec2', operation + '-instances', '--instance-ids', *remaining)
        commands.invoke(f'lifecycle-wait-{index}', ['aws', '--profile', REF['profile'], '--region', REF['region'],
                        'ec2', 'wait', 'instance-stopped' if action == 'pause' else 'instance-running', '--instance-ids', *group])
    return {'action': action, 'retained_volumes': disks, 'data_recovery_accepted': False,
            'runtime_accepted': False}

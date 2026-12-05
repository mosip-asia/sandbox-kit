#!/usr/bin/env python3
"""Derive stage reviews inside the existing workflow.

prepare-review copies a protected bundle, binds it to the checked-out source and
applies one named recipe; its result is always unapproved. approve-review is a
separate dispatch naming that exact candidate. Neither action reaches a cluster,
Terraform state or an initialization record.
"""
import argparse
import hashlib
import copy
import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
import chain_stage_output
import kit_environments as ke
import public_entry_access
from reference_runtime import APPLY_TIMEOUT_SECONDS, decode_json, digest, read_bound
from kit_environments import host_name, load as load_config, operation_scope, reference_identity, runner_source_path

KIT = Path(__file__).resolve().parents[2]
REF = reference_identity()
# The hosted runner checks the repository out at /home/runner/work/<name>/<name>/.
SOURCE = runner_source_path(load_config())
BUNDLE = '/home/runner/work/_temp/reference/'
# Defaults for the registered reference environment; main() replaces them for the environment it is asked about.
BUCKET = REF['bucket']
ACCOUNT = REF['account']
REGION = REF['region']
PREFIX = REF['state_prefix'] + '/reviews/stages/'
RUNS = REF['state_prefix'] + '/runs/'
VALIDITY_HOURS = 12
PLAN_FILES = ('prepared.tfplan', 'prepared-plan.json')
# The shared runtime apply budget is 100 minutes, within the two-hour AWS role session.
PLAN_FIELDS = ('allowed_addresses', 'plan_path', 'plan_sha256', 'plan_json_path', 'plan_json_sha256', 'apply_timeout_seconds')
PHASE_SOURCES = {'licensing': 'partner', 'verify': 'services', 'services': 'services'}
HANDOFF = 'bootstrap-inputs/initialization-handoff.json'
RETAINED_LOCK = 'bootstrap-inputs/retained-lock.json'
DEPLOYED_REVIEW = '9ee20a5c4ddf032a960fec76c700185035e2f50ea8a82125d70caaaccfa17226'
GENERATED = '/home/runner/work/_temp/reference-logs/commands/esignet-inputs/'
GENERATED_PATTERN = re.compile(r'/home/runner/work/_temp/reference-logs/(?:step[0-9]{2}/)?commands/esignet-inputs/')
COMPILED_FILES = ('retained.json', 'extended-lock.json', 'initialization-handoff.json', 'credentials.json')


def stage_of(review):
    if operation_scope(review.get('environment', ''))['profile'] not in ('rdi-reference', 'hackathon') or tuple(review.get('stages', {})) != ('mosip',):
        raise ValueError('Review preparation supports only the single reviewed MOSIP stage')
    stage = review['stages']['mosip']
    if stage.get('capacity_apply_allowed') is not False or not (stage.get('capability') or stage.get('esignet_preparation')):
        raise ValueError('Review preparation requires a capability stage with capacity execution held')
    return stage


DESTROY_STAGES = ('mosip', 'platform', 'capacity')
DESTROY_KEEP = ('tfvars_path', 'tfvars_sha256')


def destroy_stages(review):
    """The three ordered disposal stages of an environment teardown review, or None."""
    stages = review.get('stages', {})
    if tuple(stages) != DESTROY_STAGES:
        return None
    if operation_scope(review.get('environment', ''))['profile'] not in ('rdi-reference', 'hackathon') or any(s.get('disposal') is not True or s.get('capability') or s.get('bootstrap') for s in stages.values()):
        raise ValueError('Environment teardown requires three plain disposal stages')
    return [stages[name] for name in DESTROY_STAGES]


PLAIN_STAGES = ('capacity', 'hosts', 'observation', 'rancher', 'platform', 'mosip')
STAGE_STRIP = PLAN_FIELDS + ('approved', 'authorization_id', 'disposal', 'reapply', 'destroy_guard', 'retained_addresses',
                             'plan_targets', 'already_disposed', 'observation_install_recovery', 'observation_preinitialization_recovery',
                             'platform_preinitialization_recovery', 'platform_completion_recovery',
                             'mosip_preinitialization_recovery', 'mosip_completion_recovery')


def plain_stage(review):
    """One ordinary deployment stage review (no capability, lifecycle or teardown), or None."""
    stages = review.get('stages', {})
    scope = operation_scope(review.get('environment', ''))
    allowed = PLAIN_STAGES if scope['profile'] == 'rdi-reference' else ('capacity', 'hosts', 'platform', 'mosip')
    if len(stages) != 1 or tuple(stages)[0] not in allowed:
        return None
    stage = next(iter(stages.values()))
    if ('capability' in stage or 'esignet_preparation' in stage or stage.get('action') in ('pause', 'resume') or
            stage.get('public_entry_action')):
        return None
    return stage


PUBLIC_ENTRY_ACTIONS = frozenset(('smoke-create', 'smoke-cleanup', 'prepare', 'publish', 'unpublish', 'destroy'))


def _public_entry_dns_conflicts(existing, domain, *, wildcard_expected=False):
    """True if a record already holds one of the two application names. A deployed environment always has its private
    wildcard record, so a production caller sets `wildcard_expected`; the smoke runs on an empty zone and refuses a wildcard."""
    if not isinstance(existing, dict):
        raise ValueError('Public-entry DNS inventory is incomplete')
    records = existing.get('ResourceRecordSets')
    if existing.get('IsTruncated') or not isinstance(records, list):
        raise ValueError('Public-entry DNS inventory is incomplete')
    names = {f'{label}.{domain}' for label in ('register', 'iam')} | (set() if wildcard_expected else {f'*.{domain}'})
    actual = {str(row.get('Name', '')).lower().replace(r'\052', '*').rstrip('.') for row in records
              if isinstance(row, dict)}
    return bool(names & actual)


def public_entry_stage(review):
    stages = review.get('stages', {})
    if operation_scope(review.get('environment', ''))['profile'] != 'rdi-reference' or tuple(stages) != ('capacity',):
        return None
    stage = stages['capacity']
    return stage if stage.get('public_entry_action') in PUBLIC_ENTRY_ACTIONS else None


def _public_entry_context(review, inputs, kit=KIT, *, deployed=False, check_dns=True):
    """Read the registered shared network and verify the approved public subnets."""
    import boto3
    from runner_capacity_inputs import verify_public_network
    from kit_environments import environment as declared

    environment = review['environment']
    config = load_config()
    selected = declared(environment, config)
    if (selected['profile'] != 'rdi-reference' or
            set(config.get('environments', {}).get(environment, {}).get('public_access', {}).get('applications', [])) != {'register-id', 'iam'}):
        raise ValueError('Public-entry smoke requires the registered RDI two-application selection')
    shared_id = config.get('shared_base', {}).get('id')
    if not isinstance(shared_id, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', shared_id):
        raise ValueError('Public-entry smoke requires one registered shared network')
    raw = aws(['s3', 'cp', 's3://' + BUCKET + '/shared/' + shared_id + '/base/terraform.tfstate', '-'])
    state = decode_json(raw)
    contract = state.get('outputs', {}).get('contract', {})
    handoff = contract.get('value', {}).get('resource_handoff')
    if not isinstance(handoff, dict):
        raise ValueError('Public-entry shared network handoff is unavailable')
    vpc_id = handoff.get('vpc_id')
    if not isinstance(vpc_id, str) or not re.fullmatch(r'vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})', vpc_id):
        raise ValueError('Public-entry shared network has an invalid VPC')
    ec2 = boto3.Session().client('ec2', region_name=REGION)
    subnet_ids = verify_public_network(config, handoff, ec2)
    public_zone_id = config.get('dns', {}).get('hosted_zone_id')
    if not isinstance(public_zone_id, str) or not re.fullmatch(r'Z[A-Z0-9]{8,31}', public_zone_id):
        raise ValueError('Public-entry smoke requires the registered public hosted zone')
    zone_data = decode_json(aws(['route53', 'get-hosted-zone', '--id', public_zone_id]))
    zone = zone_data.get('HostedZone', {})
    zone_name = zone.get('Name', '').lower().rstrip('.')
    if (str(zone.get('Id', '')).rsplit('/', 1)[-1] != public_zone_id or
            zone.get('Config', {}).get('PrivateZone') is not False or
            not (selected['domain'] == zone_name or selected['domain'].endswith('.' + zone_name))):
        raise ValueError('Registered public-entry zone is not the environment public DNS zone')
    existing = decode_json(aws(['route53', 'list-resource-record-sets', '--hosted-zone-id', public_zone_id]))
    if check_dns and _public_entry_dns_conflicts(existing, selected['domain'], wildcard_expected=deployed):
        raise ValueError('Public-entry smoke refuses to override existing application or wildcard DNS records')
    return {'environment': environment, 'domain': selected['domain'], 'vpc_id': vpc_id,
            'subnet_ids': subnet_ids, 'shared_base': shared_id, 'public_zone_id': public_zone_id}


def public_entry_prepare(review, action, bundle, revision, *, kit=KIT):
    """Derive a reviewed smoke create or cleanup candidate from a retained capacity review."""
    if action not in ('smoke-create', 'smoke-cleanup') or tuple(review.get('stages', {})) != ('capacity',):
        raise ValueError('Public-entry smoke requires one RDI capacity review')
    if review['environment'] != REF['id']:
        raise ValueError('Public-entry smoke is restricted to the registered RDI environment')
    stage = review['stages']['capacity']
    if action == 'smoke-cleanup':
        if (stage.get('public_entry_action') != 'smoke-create' or stage.get('approved') is not True or
                not isinstance(stage.get('public_entry_scope'), dict)):
            raise ValueError('Smoke cleanup requires the approved smoke-create review')
        scope = dict(stage['public_entry_scope'])
        tfvars_path = Path(stage['tfvars_path'])
        inputs = decode_json(read_bound(tfvars_path, stage['tfvars_sha256']))
    else:
        if stage.get('public_entry_action') is not None:
            raise ValueError('Smoke create requires an ordinary capacity review')
        cidr = os.environ.get('KIT_PUBLIC_ENTRY_SMOKE_SOURCE_CIDR', '')
        try:
            network = ipaddress.IPv4Network(cidr, strict=True)
            if network.prefixlen != 32 or not network.network_address.is_global or network.network_address.is_multicast:
                raise ValueError()
        except (TypeError, ValueError):
            raise ValueError('Smoke create needs one public IPv4 /32 in KIT_PUBLIC_ENTRY_SMOKE_SOURCE_CIDR') from None
        tfvars_path = Path(stage['tfvars_path'])
        inputs = decode_json(read_bound(tfvars_path, stage['tfvars_sha256']))
        scope = _public_entry_context(review, inputs, kit)
        scope['smoke_source_cidr'] = str(network)

    # Rebind current sources and clear any old plan/authorization before changing the one reviewed input.
    if action == 'smoke-create':
        review = stage_rebind(review, kit)
        stage = review['stages']['capacity']
        tfvars_path = Path(stage['tfvars_path'])
        inputs = decode_json(read_bound(tfvars_path, stage['tfvars_sha256']))
    else:
        clear_plan(stage)
        rows = {row['path']: dict(row) for row in stage['bound_files']
                if row['path'].startswith(BUNDLE) and row['path'][len(BUNDLE):] not in PLAN_FILES}
        rows.update({row['path']: row for row in destroy_sources(kit, review['environment'])})
        stage['bound_files'] = sorted(rows.values(), key=lambda row: row['path'])
        refresh_nested(stage, kit)
        review['kit_revision'] = revision
    if action == 'smoke-create':
        inputs['foundation'] = None
        inputs['public_entry'] = {'public_subnet_ids': scope['subnet_ids'], 'publish_dns': True,
                                  'smoke_source_cidr': scope['smoke_source_cidr'], 'vpc_id': scope['vpc_id']}
    else:
        if inputs.get('public_entry', {}).get('smoke_source_cidr') != scope.get('smoke_source_cidr'):
            raise ValueError('Smoke cleanup input differs from the reviewed create')
        inputs.pop('public_entry', None)
    raw = (json.dumps(inputs, sort_keys=True, indent=2) + '\n').encode()
    tfvars_path.write_bytes(raw)
    tfvars_path.chmod(0o600)
    stage['tfvars_sha256'] = digest(raw)
    for row in stage['bound_files']:
        if row['path'] == str(tfvars_path):
            row['sha256'] = stage['tfvars_sha256']
            break
    else:
        raise ValueError('Public-entry tfvars are not part of the protected review')
    stage.update(public_entry_action=action, public_entry_scope=scope, approved=False,
                 capacity_apply_allowed=False, disposal=False, reapply=False)
    stage.pop('authorization_id', None)
    review['kit_revision'] = revision
    return review


def chain_ssh_key(environment, chain_id):
    """The chain's retained SSH private key from the protected secret store, as the diagnostic and repair jobs read it."""
    import chain_authorization_dispatch as dispatch
    import chain_secret_store
    import chain_state_store
    store = dispatch.authorization_store(environment, ke.load())
    state = chain_state_store.ChainStateStore(store.client, store.bucket, store.account_id, store.kms_key_arn, environment, chain_id,
                                              storage_protection_verifier=store.storage_protection_verifier).read()[0]
    secrets = chain_secret_store.ChainSecretStore(store.client, store.bucket, store.account_id, store.kms_key_arn, environment,
                                                  state['deployment_generation'], storage_protection_verifier=store.storage_protection_verifier)
    return secrets.read('ssh-private-key')[0]


def public_entry_production(review, action, bundle, revision, fetch, ssh_key, *, kit=KIT, scan=None):
    """Derive a reviewed production prepare, publish or unpublish candidate for the retained RDI deployment.

    `prepare` starts from the deployment's ordinary capacity review and takes the Main support host from the retained
    inventory. `publish` and `unpublish` start from the approved review of the previous phase. `publish` also binds the
    SSH key and a host key pinned to the fingerprint the hosts stage authenticated, for the isolated listener check.
    `fetch(name, target)` reads a file the workflow placed in this run's retained outputs; `ssh_key()` returns the key.
    """
    if action not in ('prepare', 'publish', 'unpublish', 'destroy', 'close') or tuple(review.get('stages', {})) != ('capacity',):
        raise ValueError('Production public entry requires one RDI capacity review')
    if review['environment'] != REF['id']:
        raise ValueError('Production public entry is restricted to the registered RDI environment')
    stage = review['stages']['capacity']
    tfvars_path = Path(stage['tfvars_path'])
    inputs = decode_json(read_bound(tfvars_path, stage['tfvars_sha256']))
    if action in ('prepare', 'destroy', 'close'):
        # Both start from the deployment's ordinary capacity review: prepare adds the closed entry, destroy removes whatever entry exists
        # (prepared, published, partly applied or absent), whichever state the earlier phases left.
        if stage.get('public_entry_action') is not None:
            raise ValueError('%s requires an ordinary capacity review' % action.capitalize())
        if not isinstance(inputs.get('foundation'), dict):
            raise ValueError('%s requires the deployed hosts in the capacity inputs' % action.capitalize())
        retained = Path(bundle) / '.public-entry-inventory.json'
        fetch('foundation-inventory.json', retained)
        host = public_entry_access.support_host(decode_json(retained.read_bytes()))
        retained.unlink()
        # Removing an entry expects its own aliases to exist, so only a new entry is checked for a record collision.
        scope = _public_entry_context(review, inputs, kit, deployed=True, check_dns=(action == 'prepare'))
        scope.update(host)
        review = stage_rebind(review, kit)
        stage = review['stages']['capacity']
        tfvars_path = Path(stage['tfvars_path'])
        inputs = decode_json(read_bound(tfvars_path, stage['tfvars_sha256']))
        if action in ('prepare', 'close'):
            inputs['public_entry'] = {'public_subnet_ids': scope['subnet_ids'], 'publish_dns': False, 'smoke_source_cidr': None}
        else:
            inputs.pop('public_entry', None)
    else:
        previous = 'prepare' if action == 'publish' else 'publish'
        if (stage.get('public_entry_action') != previous or stage.get('approved') is not True or
                not isinstance(stage.get('public_entry_scope'), dict)):
            raise ValueError('%s requires the approved %s review' % (action.capitalize(), previous))
        scope = dict(stage['public_entry_scope'])
        entry = inputs.get('public_entry')
        if (not isinstance(entry, dict) or entry.get('publish_dns') is not (previous == 'publish') or
                entry.get('public_subnet_ids') != scope.get('subnet_ids') or entry.get('smoke_source_cidr') is not None):
            raise ValueError('%s input differs from the reviewed %s' % (action.capitalize(), previous))
        clear_plan(stage)
        ssh_files = (public_entry_access.KEY_NAME, public_entry_access.KNOWN_HOSTS_NAME, 'public-entry-kubectl', 'public-entry-main.kubeconfig')
        rows = {row['path']: dict(row) for row in stage['bound_files']
                if row['path'].startswith(BUNDLE) and row['path'][len(BUNDLE):] not in PLAN_FILES + ssh_files}
        rows.update({row['path']: row for row in destroy_sources(kit, review['environment'])})
        stage['bound_files'] = sorted(rows.values(), key=lambda row: row['path'])
        refresh_nested(stage, kit)
        stage.pop('public_entry_ssh', None)
        stage.pop('public_entry_register', None)
        inputs['public_entry'] = dict(entry, publish_dns=(action == 'publish'))
    raw = (json.dumps(inputs, sort_keys=True, indent=2) + '\n').encode()
    tfvars_path.write_bytes(raw)
    tfvars_path.chmod(0o600)
    stage['tfvars_sha256'] = digest(raw)
    for row in stage['bound_files']:
        if row['path'] == str(tfvars_path):
            row['sha256'] = stage['tfvars_sha256']
            break
    else:
        raise ValueError('Public-entry tfvars are not part of the protected review')
    if action == 'publish':
        pin = Path(kit) / 'terraform/upstream/kubectl-tool.json'
        stage['bound_files'].append({'path': SOURCE + 'terraform/upstream/kubectl-tool.json', 'sha256': digest(pin.read_bytes()), 'private': False})
        retained = Path(bundle) / '.public-entry-handoff.json'
        fetch('host-handoff.json', retained)
        handoff = decode_json(retained.read_bytes())
        retained.unlink()
        known = public_entry_access.pinned_known_hosts(
            scope['support_id'], scope['support_ip'], (scan or public_entry_access.scan_host)(scope['support_ip']),
            handoff.get('authenticated_host_fingerprints'))
        public_entry_access.bind_ssh(stage, bundle, BUNDLE, ssh_key(), known)
        public_entry_access.bind_register(stage, bundle, BUNDLE, fetch)
    stage.update(public_entry_action='unpublish' if action == 'close' else action, public_entry_scope=scope, approved=False,
                 capacity_apply_allowed=False, disposal=False, reapply=False)
    stage.pop('authorization_id', None)
    review['kit_revision'] = revision
    return review


def all_stages(review):
    public_entry = public_entry_stage(review)
    teardown = destroy_stages(review)
    if teardown:
        return teardown
    if public_entry is not None:
        return [public_entry]
    plain = plain_stage(review)
    return [plain] if plain else [single_stage(review)]


def stage_rebind(review, kit=KIT):
    """Reuse an earlier stage review for a fresh deployment: current source, no saved plan, unapproved."""
    stage = plain_stage(review)
    if stage is None:
        raise ValueError('stage-rebind requires one ordinary deployment stage review')
    rows = {r['path']: dict(r) for r in stage['bound_files'] if r['path'].startswith(BUNDLE) and r['path'][len(BUNDLE):] not in PLAN_FILES}
    for row in destroy_sources(kit, review['environment']):
        rows[row['path']] = row
    for key in STAGE_STRIP:
        stage.pop(key, None)
    stage.update(bound_files=sorted(rows.values(), key=lambda r: r['path']), approved=False, capacity_apply_allowed=False)
    refresh_nested(stage, kit)  # Nested source records such as the bootstrap lock.
    return review


def capacity_reapply(review, kit=KIT):
    """Rebind a selection capacity review for the machines that already exist, so a plan may change only what the
    reapply rules allow (the environment's DNS records can be added; everything else must be a no-op)."""
    if operation_scope(review['environment'])['profile'] == 'rdi-reference':
        raise ValueError('capacity-reapply is for selection environments')
    if tuple(review.get('stages', {})) != ('capacity',):
        raise ValueError('capacity-reapply requires a capacity stage review')
    result = stage_rebind(review, kit)
    result['stages']['capacity']['reapply'] = True
    return result


HOST_REVIEW = 'host-review.json'
HOST_INVENTORY = 'inventory.json'


def hosts_prepare(review, bundle, fetch, now, kit=KIT, initialize='all'):
    """Fresh host bootstrap from a capacity deploy run: its inventory and its fresh data volumes.

    initialize='observ' keeps Main's support volumes, which an interrupted
    bootstrap of the same fresh hosts already formatted and mounted.
    """
    selection = operation_scope(review['environment'])['profile'] != 'rdi-reference'
    if selection:
        if initialize not in ('all', 'nginx'):
            raise ValueError('Selection host preparation supports a fresh run or NGINX-only repair')
        import profile_transport as transport
    else:
        import reference_transport as transport
    stage = stage_rebind(review, kit)['stages']['hosts']
    config = stage['host_bootstrap']
    fetch('foundation-inventory.json', Path(bundle)/HOST_INVENTORY)
    raw = (Path(bundle)/HOST_INVENTORY).read_bytes()
    if selection:
        from profile_cluster import verify_inventory
        hosts = verify_inventory(json.loads(raw), review['environment'])
    else:
        from reference_cluster import verify_inventory
        hosts = verify_inventory(json.loads(raw))
    volumes = sorted(d['volume_id'] for n, h in hosts.items() for d in (h.get('data_disks') or {}).values()
                     if initialize == 'all' or (initialize == 'observ' and n == host_name(REF['id'], 'observ', 'support')))
    host_review = json.loads((Path(bundle)/HOST_REVIEW).read_bytes())
    expected_scope = review['environment'] + ('-host-bootstrap' if selection else '-reference-host-bootstrap')
    if host_review.get('scope') != expected_scope or digest((Path(bundle)/'ssh-key').read_bytes()) != host_review['ssh_key_sha256']:
        raise ValueError('Host review template or SSH key differs')
    if not selection:
        # Bind the exact single-config selection into the protected host review.
        # Nonempty selections are currently rejected until the public lifecycle exists.
        host_review['public_applications'] = ke.selected_public_applications(review['environment'])
    for key in ('resume_from',):
        host_review.pop(key, None)
    if initialize == 'nginx':
        host_review['resume_from'] = 'nginx'  # Front proxies only, on Ready clusters; nothing initialized.
    host_review.update(phase='reapply' if initialize == 'nginx' else 'deploy', expires_at=(now+datetime.timedelta(hours=5, minutes=50)).isoformat(),
                       source_hashes=transport.source_hashes(), lock_sha256=digest((Path(kit)/'upstream-lock.json').read_bytes()),
                       inventory_sha256=digest(raw), initialize_volume_ids=volumes, approved=False, execution_authorization_id=None)
    (Path(bundle)/HOST_REVIEW).write_text(json.dumps(host_review, indent=2)+'\n')
    for name, field in ((HOST_REVIEW, 'review'), (HOST_INVENTORY, 'inventory')):
        if config[field]['path'] != BUNDLE+name:
            raise ValueError('Host bootstrap template uses unexpected input names')
        replace_bound(stage, name, bundle)
        config[field]['sha256'] = digest((Path(bundle)/name).read_bytes())
    return review


TEXT_SUFFIXES = ('.json', '.conf', '.kubeconfig', '.yaml', '.yml', '.txt', '.hcl')


def ip_pattern(ip):
    return re.compile(r'(?<![0-9.])' + re.escape(ip) + r'(?![0-9])')


def api_ip(raw):
    found = set(re.findall(rb'server: https://([0-9.]+):6443', raw))
    if len(found) != 1:
        raise ValueError('A kubeconfig must name exactly one private API endpoint')
    return found.pop().decode()


def admin_password(bundle, rows):
    """The PostgreSQL admin password a template bundle carried, if any."""
    import configparser
    found = set()
    for row in rows:
        name = row['path'][len(BUNDLE):]
        if name.endswith('.conf') and 'postgres' in name:
            parser = configparser.ConfigParser(interpolation=None)
            parser.read_string((Path(bundle)/name).read_text())
            found.update(parser[s]['password'] for s in parser.sections() if parser[s].get('user') == 'postgres' and parser[s].get('password'))
    if len(found) > 1:
        raise ValueError('Template bundle carries more than one PostgreSQL admin password')
    return found.pop() if found else None


def refresh_bundle_refs(value, bundle):
    if isinstance(value, dict):
        if isinstance(value.get('path'), str) and value['path'].startswith(BUNDLE) and 'sha256' in value and (Path(bundle)/value['path'][len(BUNDLE):]).is_file():
            value['sha256'] = digest((Path(bundle)/value['path'][len(BUNDLE):]).read_bytes())
        for child in value.values():
            refresh_bundle_refs(child, bundle)
    elif isinstance(value, list):
        for child in value:
            refresh_bundle_refs(child, bundle)


def masterdata_window(stage, bundle, fetch, finished_at, now):
    """Schema seeding happened in the platform first initialization; masterdata loads in this review's window."""
    target = Path(bundle)/'.platform-initialization.json'
    fetch('platform-first-initialization.json', target)
    record = json.loads(target.read_bytes()); target.unlink()
    if record.get('status') != 'passed' or not isinstance(record.get('seconds'), (int, float)):
        raise ValueError('The platform first initialization must have passed')
    end = finished_at('platform-first-initialization.json')
    start = end - datetime.timedelta(seconds=record['seconds'])
    seed = (start - datetime.timedelta(minutes=10), end + datetime.timedelta(minutes=10))
    if seed[1] - seed[0] > datetime.timedelta(hours=6) or seed[1] > now:
        raise ValueError('Schema seed window must be bounded and precede masterdata initialization')
    window = {'seed_not_before': seed[0].isoformat(), 'seed_not_after': seed[1].isoformat(),
              'not_before': now.isoformat(), 'not_after': (now + datetime.timedelta(hours=5, minutes=50)).isoformat()}
    record = stage['bootstrap']['masterdata']['window']
    name = record['path'][len(BUNDLE):] if isinstance(record, dict) and 'path' in record else None
    if name:
        (Path(bundle)/name).write_text(json.dumps(window, indent=2) + '\n')
    else:
        stage['bootstrap']['masterdata']['window'] = window


def cluster_handoff(review, bundle, detail, fetch_for, cluster_uid, kit=KIT, object_time=None, now=None, disposal=False):
    """Bind a stage review to freshly bootstrapped clusters.

    The hosts deploy run hands off both kubeconfigs and the new PostgreSQL admin
    password; the capacity run hands off the inventory. Old support-host IPs
    (from the template's kubeconfigs) and the old admin password are replaced
    in every bound text input, cluster identities are read live, and every
    bundle reference is re-hashed.
    """
    match = re.fullmatch(r'([0-9]+)x([0-9]+)(?:x([0-9]+))?(?:x([0-9]+))?', detail)
    if not match:
        raise ValueError('cluster-handoff requires <hosts run>x<capacity run>[x<rancher run>[x<platform initialization run>]]')
    hosts_fetch, capacity_fetch = fetch_for(match.group(1)), fetch_for(match.group(2))
    clusters = ('main', 'observ') if operation_scope(review['environment'])['profile'] == 'rdi-reference' else ('main',)
    template_lock = (plain_stage(review) or {}).get('bootstrap', {}).get('lock', {}).get('sha256')
    stage = plain_stage(stage_rebind(review, kit))
    bootstrap = stage.get('bootstrap')
    # A plain stage with no bootstrap section (observation) is bound by the conventional kubeconfig names alone.
    kube = bootstrap['kubernetes'] if bootstrap else {'kubeconfigs': {c: {'path': BUNDLE+c+'.kubeconfig'} for c in clusters}}
    bootstrap = bootstrap or {}
    rows = [r for r in stage['bound_files'] if r['path'].startswith(BUNDLE)]
    replacements, new_configs = [], {}
    handoff = bootstrap.get('rancher_handoff')
    if handoff:
        # Later stages consume the new Rancher handoff; its cluster ID also appears in monitoring inputs.
        if not match.group(3):
            raise ValueError('This stage needs the Rancher run that produced its handoff')
        name = handoff['path'][len(BUNDLE):]
        old_id = json.loads((Path(bundle)/name).read_bytes())['cluster_id']
        target = Path(bundle)/'.new-rancher-handoff.json'
        fetch_for(match.group(3))('rancher-handoff.json', target)
        new_id = json.loads(target.read_bytes())['cluster_id']
        if not re.fullmatch(r'c-[a-z0-9]{5}', old_id) or not re.fullmatch(r'c-[a-z0-9]{5}', new_id):
            raise ValueError('Unexpected Rancher cluster identity')
        new_configs[name] = target
        replacements.append((re.compile(r'(?<![a-z0-9-])' + re.escape(old_id) + r'(?![a-z0-9])'), new_id))
    if set(kube['kubeconfigs']) != set(clusters):
        raise ValueError('Reviewed kubeconfig set differs from the selected cluster layout')
    for cluster in clusters:
        name = kube['kubeconfigs'][cluster]['path'][len(BUNDLE):]
        target = Path(bundle)/('.new-'+cluster+'.kubeconfig')
        hosts_fetch('hosts/'+cluster+'.kubeconfig', target)
        new_configs[name] = target
        old, new = api_ip((Path(bundle)/name).read_bytes()), api_ip(target.read_bytes())
        replacements.append((ip_pattern(old), new))
    target = Path(bundle)/'.new-postgres.password'
    hosts_fetch('hosts/postgres.password', target)
    new_password = target.read_text().strip(); target.unlink()
    old_password = admin_password(bundle, rows)
    if not re.fullmatch(r'[A-Za-z0-9._~-]{16,}', new_password):
        raise ValueError('Unexpected PostgreSQL admin password handoff')
    before = {row['path']: row['sha256'] for row in rows}
    if tuple(review['stages']) == ('mosip',) and not disposal:  # deployment-only corrections and windows
        if operation_scope(review['environment'])['profile'] == 'rdi-reference':
            enable_onboarder_ida(stage, bundle)
        if 'masterdata' in bootstrap:
            if not match.group(4) or object_time is None:
                raise ValueError('MOSIP needs the platform initialization run for its masterdata windows')
            masterdata_window(stage, bundle, fetch_for(match.group(4)), lambda name: object_time(match.group(4), name), now)
    for row in rows:
        name = row['path'][len(BUNDLE):]
        path = Path(bundle)/name
        if name in new_configs:
            new_configs[name].replace(path); path.chmod(0o600)
        elif name == 'inventory.json':
            capacity_fetch('foundation-inventory.json', path)
        elif name.endswith(TEXT_SUFFIXES) and name not in PLAN_FILES:
            text = path.read_text()
            for pattern, new in replacements:
                text = pattern.sub(new, text)
            if old_password and old_password != new_password:
                text = text.replace(old_password, new_password)
            path.write_text(text)
        row['sha256'] = digest(path.read_bytes())
    # Inputs pin each other's digests (for example values_sha256 in tfvars):
    # carry every changed digest through all bound text inputs until stable.
    current_lock = digest((Path(kit)/'upstream-lock.json').read_bytes())
    for _ in range(5):
        moved = {before[r['path']]: r['sha256'] for r in rows if before[r['path']] != r['sha256']}
        if template_lock and template_lock != current_lock:
            # Contracts derived from the lock record its digest; their pins are re-checked against it at use.
            moved[template_lock] = current_lock
        changed = False
        for row in rows:
            name = row['path'][len(BUNDLE):]
            if not name.endswith(TEXT_SUFFIXES) or name in PLAN_FILES:
                continue
            path = Path(bundle)/name
            text = path.read_text()
            updated = text
            for old, new in moved.items():
                updated = updated.replace(old, new)
            if name.endswith('masterdata-contract.json'):
                updated = reversion_masterdata(updated)
            if updated != text:
                path.write_text(updated); changed = True
                row['sha256'] = digest(path.read_bytes())
        if not changed:
            break
    else:
        raise ValueError('Bound input digests did not converge')
    if 'kubectl' in kube:
        tool = Path(bundle)/kube['kubectl']['path'][len(BUNDLE):]
        if digest(tool.read_bytes()) != kube['kubectl']['sha256']:
            raise ValueError('Reviewed kubectl differs')
        tool.chmod(0o700)
        kube['cluster_uids'] = {cluster: cluster_uid(tool, Path(bundle)/kube['kubeconfigs'][cluster]['path'][len(BUNDLE):]) for cluster in clusters}
    contract = bootstrap.get('workload_contract') if tuple(review['stages']) == ('mosip',) else None
    if contract:
        # The reviewed workload contract names the live cluster; the template carries a placeholder for it.
        path = Path(bundle)/contract['path'][len(BUNDLE):]
        document = json.loads(path.read_bytes())
        if document.get('cluster_uid') in ('REPLACE-WITH-LIVE-CLUSTER-UID', kube['cluster_uids']['main']):
            document['cluster_uid'] = kube['cluster_uids']['main']
            path.write_text(json.dumps(document, indent=2) + '\n')
            path.chmod(0o600)
        else:
            raise ValueError('The workload contract names a different cluster')
    if (tuple(review['stages']) == ('mosip',) and 'capability' not in stage and 'esignet_preparation' not in stage
            and BUNDLE+'inventory.json' in {r['path'] for r in stage['bound_files']}):
        stage['destroy_guard'] = selection_destroy_guard(review['environment'], stage, kube)
    refresh_bundle_refs(stage, bundle)
    if 'tfvars_path' in stage:
        stage['tfvars_sha256'] = digest((Path(bundle)/stage['tfvars_path'][len(BUNDLE):]).read_bytes())
    return review


# 'lock' too: a teardown must keep the Rancher handoff byte-identical to the platform review's, which a lock change since the
# deployment would otherwise break (the cluster handoff rewrites the old lock hash in every bound file).
TEARDOWN_STRIP = ('rancher_handoff', 'masterdata', 'lock')


def teardown_handoff(review, bundle, detail, fetch_for, cluster_uid, **options):
    """Bind a retained reference platform or MOSIP review to the live clusters as a disposal source.

    A teardown of layers whose state is empty needs the reviewed Terraform inputs and the live inspection contract, not
    the Rancher handoff or the masterdata windows of a deployment, so those two sections are dropped and the stage
    takes only the hosts and capacity runs: `<hosts run>x<capacity run>`. A MOSIP stage also gets its capacity
    inventory row, so `cluster_handoff` can attach the teardown guard."""
    if not re.fullmatch(r'[0-9]+x[0-9]+', detail):
        raise ValueError('teardown-handoff takes only <hosts run>x<capacity run>')
    if operation_scope(review['environment'])['profile'] != 'rdi-reference':
        raise ValueError('teardown-handoff is for the reference profile')
    stage = plain_stage(review)
    if stage is None or tuple(review['stages']) not in (('platform',), ('mosip',)) or 'bootstrap' not in stage:
        raise ValueError('teardown-handoff requires one plain platform or MOSIP review with a bootstrap section')
    for key in TEARDOWN_STRIP:
        stage['bootstrap'].pop(key, None)
    # The bound files stay: the Terraform inputs may still read them when planning the disposal.
    rows = stage['bound_files']
    bound = {r['path'] for r in rows}
    if tuple(review['stages']) == ('mosip',) and BUNDLE+'inventory.json' not in bound:
        placeholder = b'{"hosts": {}}\n'
        (Path(bundle)/'inventory.json').write_bytes(placeholder)
        (Path(bundle)/'inventory.json').chmod(0o600)
        rows.append({'path': BUNDLE+'inventory.json', 'sha256': digest(placeholder), 'private': True})
    return cluster_handoff(review, bundle, detail, fetch_for, cluster_uid, disposal=True, **options)


def selection_destroy_guard(environment, stage, kube):
    """The live-inspection contract a teardown needs, from the bound capacity inventory and the profile's clusters
    (one for a selection profile, main and observ for the reference)."""
    scope = operation_scope(environment)
    clusters = ('main', 'observ') if scope['profile'] == 'rdi-reference' else ('main',)
    bound = {row['path'] for row in stage['bound_files']}
    inventory = BUNDLE+'inventory.json'
    if set(kube['kubeconfigs']) != set(clusters) or set(kube['cluster_uids']) != set(clusters):
        raise ValueError('The teardown guard needs exactly the profile\'s clusters')
    paths = {inventory, kube['kubectl']['path']} | {kube['kubeconfigs'][c]['path'] for c in clusters}
    if not paths <= bound:
        raise ValueError('Teardown needs the capacity inventory, the kubeconfigs and kubectl bound in the stage')
    ref = lambda path: {'path': path, 'sha256': '0'*64}  # Re-hashed by refresh_bundle_refs from the bundle file.
    return {'account': scope['account'], 'region': scope['region'], 'inventory': ref(inventory),
            'kubectl': dict(kube['kubectl']),
            'clusters': {c: {'kubeconfig': ref(kube['kubeconfigs'][c]['path']), 'kube_system_uid': kube['cluster_uids'][c]} for c in clusters}}


def reversion_masterdata(text):
    """The masterdata contract's version is a self-hash over its body; keep it consistent after rebinding."""
    from reference_masterdata import canonical
    value = json.loads(text)
    body = {k: v for k, v in value.items() if k != 'version'}
    version = hashlib.sha256(canonical(body)).hexdigest()
    if value.get('version') == version:
        return text
    value['version'] = version
    return json.dumps(value, indent=2) + '\n'


def enable_onboarder_ida(stage, bundle):
    """Apply the compiler's onboarder-ida-module correction to an earlier compiled MOSIP input."""
    name = 'inputs/partner-onboarder.json'
    path = Path(bundle)/name
    compiled = json.loads(path.read_bytes())
    if compiled['sets'].get('onboarding.modules[0].name') != 'ida':
        raise ValueError('Pinned onboarder module order changed; review the ida module correction')
    compiled['sets']['onboarding.modules[0].enabled'] = True
    path.write_text(json.dumps(compiled, indent=2) + '\n')
    tfvars_path = Path(bundle)/stage['tfvars_path'][len(BUNDLE):]
    tfvars = json.loads(tfvars_path.read_bytes())
    updated = []
    def walk(value):
        if isinstance(value, dict):
            if value.get('path') == BUNDLE+name and 'sha256' in value:
                value['sha256'] = digest(path.read_bytes()); updated.append(1)
            for child in value.values(): walk(child)
        elif isinstance(value, list):
            for child in value: walk(child)
    walk(tfvars)
    if len(updated) != 1:
        raise ValueError('The MOSIP variables must bind the onboarder input exactly once')
    tfvars_path.write_text(json.dumps(tfvars, indent=2) + '\n')


RECOVERY_FLAGS = {'observation': 'observation_preinitialization_recovery', 'platform': 'platform_completion_recovery', 'mosip': 'mosip_completion_recovery'}


def started_recover(review, bundle, fetch_record, kit=KIT, name='observation', record_time=None):
    """Bind an interrupted first-initialization record for its scoped recovery.

    observation: neither release was created yet. mosip: the masterdata owner
    exists and only application releases and copies remain to be created.
    """
    stage = plain_stage(stage_rebind(review, kit))
    if tuple(review['stages']) != (name,) or 'bootstrap' not in stage:
        raise ValueError(name + ' recovery requires the ' + name + ' bootstrap review')
    uids = stage['bootstrap']['kubernetes']['cluster_uids']
    generation = digest(json.dumps(uids, sort_keys=True).encode())
    target = Path(bundle)/'previous-initialization.json'
    key = 'environments/'+review['environment']+'/initialization/'+generation+'/'+name+'.json'
    fetch_record(key, target)
    record = json.loads(target.read_bytes())
    if record.get('status') != 'started':
        raise ValueError('Only an interrupted started record can be recovered')
    window = stage['bootstrap'].get('masterdata', {}).get('window') if name == 'mosip' else None
    if record_time is not None and isinstance(window, dict) and window.get('not_before'):
        # The workbook rows were loaded after this record was first written and before this review, so this review's own window (it starts now) cannot contain them.
        # Found offline (24 Nov): the loaded tables would fail the audit-field check at the recovery's verification. The check keeps its bounded window for everything else.
        started_at = record_time(key)
        if not isinstance(started_at, datetime.datetime) or started_at.tzinfo is None:
            raise ValueError('The interrupted initialization record time must carry a zone')
        if started_at < datetime.datetime.fromisoformat(window['not_before']):
            window['loaded_not_before'] = started_at.astimezone(datetime.timezone.utc).isoformat()
    replace_bound(stage, 'previous-initialization.json', bundle)
    stage['bootstrap']['previous_initialization_record'] = {'path': BUNDLE+'previous-initialization.json', 'sha256': digest(target.read_bytes())}
    stage[RECOVERY_FLAGS[name]] = True
    return review


def observation_recover(review, bundle, fetch_record, kit=KIT):
    return started_recover(review, bundle, fetch_record, kit, 'observation')


def reach_report(kubeconfig):
    """Where a client stops on its way to the API address in a kubeconfig: name, TCP connect, TLS handshake. It reads
    only the server address, and never sends a credential."""
    import socket
    import ssl
    from urllib.parse import urlsplit
    try:
        server = re.search(r'server:\s*(\S+)', Path(kubeconfig).read_text()).group(1)
        parts = urlsplit(server)
        host, port = parts.hostname, parts.port or 443
    except Exception:
        return 'the kubeconfig names no API server'
    steps = []
    try:
        sock = socket.create_connection((host, port), timeout=8)
        steps.append('tcp %s:%s connected' % (host, port))
    except Exception as error:
        others = []
        for other in (22, 80, 443, 6443, 9345):  # is it this port only, or the whole path
            try:
                socket.create_connection((host, other), timeout=4).close()
                others.append('%s open' % other)
            except Exception as failure:
                others.append('%s %s' % (other, type(failure).__name__))
        return 'tcp %s:%s failed (%s); other ports: %s' % (host, port, type(error).__name__, ', '.join(others))
    try:
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # reachability only; no trust decision
        sock.settimeout(8)
        with context.wrap_socket(sock, server_hostname=host) as tls:
            steps.append('tls handshake ok (%s)' % tls.version())
    except Exception as error:
        steps.append('tls handshake failed (%s)' % type(error).__name__)
    finally:
        sock.close()
    return '; '.join(steps)


def live_cluster_uid(tool, kubeconfig):
    try:
        raw = subprocess.run([str(tool), '--kubeconfig', str(kubeconfig), '--request-timeout=30s', 'get', 'namespace', 'kube-system', '-o',
                              'jsonpath={.metadata.uid}'], capture_output=True, check=True, timeout=60).stdout.decode().strip()
    except subprocess.TimeoutExpired as error:
        raise ValueError('The cluster identity read timed out: ' + reach_report(kubeconfig)) from error
    if not re.fullmatch(r'[0-9a-f-]{36}', raw):
        raise ValueError('Unexpected cluster identity')
    return raw


def approve_host_review(stage, authorization, bundle):
    path = Path(bundle)/HOST_REVIEW
    host_review = json.loads(path.read_bytes())
    host_review.update(approved=True, execution_authorization_id=authorization)
    path.write_text(json.dumps(host_review, indent=2)+'\n')
    replace_bound(stage, HOST_REVIEW, bundle)
    stage['host_bootstrap']['review']['sha256'] = digest(path.read_bytes())


def stage_execution(bundle, revision, fetch):
    """Bind a plain stage's planning run outputs into an unapproved execution review."""
    target = Path(bundle)/'proposed-stage.json'
    fetch('proposed-stage.json', target)
    review = decode_json(target.read_bytes()); target.unlink()
    special = public_entry_stage(review)
    if special is not None:
        if review.get('kit_revision') != revision:
            raise ValueError('Public-entry execution requires this commit\'s planning run')
        for field, file in (('plan', PLAN_FILES[0]), ('plan_json', PLAN_FILES[1])):
            fetch(file, Path(bundle)/file)
            if digest((Path(bundle)/file).read_bytes()) != special[field+'_sha256']:
                raise ValueError('Public-entry saved plan differs from the planning run')
        plan = json.loads((Path(bundle)/PLAN_FILES[1]).read_bytes())
        for row in special['bound_files']:
            read_bound(row['path'], row['sha256'], private=row['private'])
        inputs = json.loads(read_bound(special['tfvars_path'], special['tfvars_sha256']))
        from reference_capacity import validate_public_entry_review
        validate_public_entry_review(special, plan, inputs, require_approved=False)
        special['bound_files'] = [r for r in special['bound_files'] if r['path'] not in (BUNDLE+PLAN_FILES[0], BUNDLE+PLAN_FILES[1])] + [
            {'path': BUNDLE+PLAN_FILES[0], 'sha256': special['plan_sha256'], 'private': True},
            {'path': BUNDLE+PLAN_FILES[1], 'sha256': special['plan_json_sha256'], 'private': True}]
        special.update(plan_path=BUNDLE+PLAN_FILES[0], plan_json_path=BUNDLE+PLAN_FILES[1], apply_timeout_seconds=APPLY_TIMEOUT_SECONDS)
        unapproved(special)
        return review
    stage = plain_stage(review)
    if stage is None or review.get('kit_revision') != revision:
        raise ValueError('Stage execution requires this commit\'s ordinary stage planning run')
    name = tuple(review['stages'])[0]
    for field, file in (('plan', PLAN_FILES[0]), ('plan_json', PLAN_FILES[1])):
        fetch(file, Path(bundle)/file)
        if digest((Path(bundle)/file).read_bytes()) != stage[field+'_sha256']:
            raise ValueError('Saved plan differs from the planning run')
    plan = json.loads((Path(bundle)/PLAN_FILES[1]).read_bytes())
    if name == 'capacity':
        if operation_scope(review['environment'])['profile'] == 'rdi-reference':
            from reference_capacity import validate_capacity
            validate_capacity(plan, stage['allowed_addresses'], bool(stage.get('disposal')), bool(stage.get('reapply')))
        else:
            from profile_capacity import validate_capacity
            validate_capacity(plan, stage['allowed_addresses'], review['environment'], bool(stage.get('disposal')), bool(stage.get('reapply')))
    else:
        from reference_runtime import assert_plan
        assert_plan(plan, stage['allowed_addresses'], bool(stage.get('disposal')), review['environment'], stage.get('observation_install_recovery', False))
    stage['bound_files'] = [r for r in stage['bound_files'] if r['path'] not in (BUNDLE+PLAN_FILES[0], BUNDLE+PLAN_FILES[1])] + [
        {'path': BUNDLE+PLAN_FILES[0], 'sha256': stage['plan_sha256'], 'private': True},
        {'path': BUNDLE+PLAN_FILES[1], 'sha256': stage['plan_json_sha256'], 'private': True}]
    stage.update(plan_path=BUNDLE+PLAN_FILES[0], plan_json_path=BUNDLE+PLAN_FILES[1], apply_timeout_seconds=APPLY_TIMEOUT_SECONDS)
    unapproved(stage)
    return review


def single_stage(review):
    """The capability stage, or a capacity lifecycle stage that can only stop or start the reviewed VMs."""
    stages = review.get('stages', {})
    if operation_scope(review.get('environment', ''))['profile'] in ('rdi-reference', 'hackathon') and tuple(stages) == ('capacity',):
        stage = stages['capacity']
        if (stage.get('action') not in ('pause', 'resume') or stage.get('capacity_apply_allowed') is not False or
                not stage.get('inventory') or not isinstance(stage.get('retained_volumes'), dict)):
            raise ValueError('Only a pause or resume lifecycle review is supported for capacity')
        return stage
    return stage_of(review)


def rebuilt_capacity(stage, bundle, fetch, describe, environment=None):
    """Bind a lifecycle review to rebuilt machines: the capacity deploy run's inventory, and the volumes
    currently attached to exactly those Kit-owned instances. The executor rechecks both live before acting."""
    environment = environment or REF['id']
    if operation_scope(environment)['profile'] == 'rdi-reference':
        from reference_cluster import verify_inventory
        inspect = verify_inventory
    else:
        from profile_cluster import verify_inventory
        inspect = lambda inventory: verify_inventory(inventory, environment)
    if stage['inventory']['path'] != BUNDLE+HOST_INVENTORY:
        raise ValueError('Lifecycle template uses an unexpected inventory name')
    fetch('foundation-inventory.json', Path(bundle)/HOST_INVENTORY)
    hosts = inspect(json.loads((Path(bundle)/HOST_INVENTORY).read_bytes()))
    ids = sorted(h['id'] for h in hosts.values())
    found = [i for r in describe(ids)['Reservations'] for i in r['Instances']]
    if sorted(i['InstanceId'] for i in found) != ids:
        raise ValueError('Live instances differ from the capacity inventory')
    disks = {}
    for instance in found:
        tags = {t['Key']: t['Value'] for t in instance.get('Tags', [])}
        if tags.get('created-by-sandbox-kit') != 'true' or tags.get('sandbox-kit-environment') != environment + '-sandbox-kit':
            raise ValueError('Lifecycle instance is not Kit-owned')
        if operation_scope(environment)['profile'] != 'rdi-reference' and tags.get('KitEnvironment') != environment:
            raise ValueError('Selection lifecycle instance has a different environment owner')
        disks[instance['InstanceId']] = sorted(b['Ebs']['VolumeId'] for b in instance['BlockDeviceMappings'])
        host = next(h for h in hosts.values() if h['id'] == instance['InstanceId'])
        if instance.get('PrivateIpAddress') != host['private_ip'] or not {d['volume_id'] for d in (host.get('data_disks') or {}).values()} <= set(disks[instance['InstanceId']]):
            raise ValueError('Live instance address or data disks differ from the capacity inventory')
    replace_bound(stage, HOST_INVENTORY, bundle)
    stage['inventory']['sha256'] = digest((Path(bundle)/HOST_INVENTORY).read_bytes())
    stage['retained_volumes'] = disks


def lifecycle_review(review, kit, bundle, revision, action, fetch=None, describe=None):
    """Bind an earlier lifecycle review to this commit. Its inventory and disk map stay byte-identical,
    unless a capacity deploy run is named, which rebinds them to the rebuilt machines."""
    stage = single_stage(review)
    if tuple(review['stages']) != ('capacity',) or stage['action'] != action:
        raise ValueError('Lifecycle recipe requires an earlier %s review' % action)
    if fetch is not None:
        rebuilt_capacity(stage, bundle, fetch, describe, review['environment'])
    rows = []
    for row in stage['bound_files']:
        path = row['path']
        if path.startswith(SOURCE):
            local = Path(kit)/path[len(SOURCE):]
            if not local.is_file():
                raise ValueError('Reviewed source file no longer exists at this commit: '+path[len(SOURCE):])
            rows.append(dict(row, sha256=digest(local.read_bytes())))
        elif path.startswith(BUNDLE):
            if digest((Path(bundle)/path[len(BUNDLE):]).read_bytes()) != row['sha256']:
                raise ValueError('Protected lifecycle input differs: '+path[len(BUNDLE):])
            rows.append(dict(row))
        else:
            raise ValueError('Unexpected bound file location')
    stage['bound_files'] = rows
    review['kit_revision'] = revision
    unapproved(stage)
    return review


def replace_bound(stage, name, bundle):
    """Bind a file this recipe replaced in the bundle."""
    path, value = BUNDLE+name, digest((Path(bundle)/name).read_bytes())
    for row in stage['bound_files']:
        if row['path'] == path:
            row['sha256'] = value
            return
    stage['bound_files'].append({'path': path, 'sha256': value, 'private': True})


def clear_plan(stage):
    for name in PLAN_FIELDS:
        stage.pop(name, None)
    stage['bound_files'] = [r for r in stage['bound_files'] if not any(r['path'] == BUNDLE+n for n in PLAN_FILES)]


def refresh_nested(value, kit):
    if isinstance(value, dict):
        if isinstance(value.get('path'), str) and value['path'].startswith(SOURCE) and 'sha256' in value:
            value['sha256'] = digest((Path(kit)/value['path'][len(SOURCE):]).read_bytes())
        for child in value.values():
            refresh_nested(child, kit)
    elif isinstance(value, list):
        for child in value:
            refresh_nested(child, kit)


def rebind(review, kit, bundle, revision, records):
    """Move source hashes to this commit; protected inputs must stay byte-identical."""
    stage = stage_of(review)
    rows, seen = [], set()
    for row in stage['bound_files']:
        path = row['path']
        if path in seen:
            raise ValueError('Duplicate bound file in source review')
        seen.add(path)
        if path.startswith(SOURCE):
            local = Path(kit)/path[len(SOURCE):]
            if not local.is_file():
                raise ValueError('Reviewed source file no longer exists at this commit: '+path[len(SOURCE):])
            rows.append(dict(row, sha256=digest(local.read_bytes())))
        elif path.startswith(BUNDLE):
            if digest((Path(bundle)/path[len(BUNDLE):]).read_bytes()) != row['sha256']:
                raise ValueError('Protected input differs from the source review: '+path[len(BUNDLE):])
            rows.append(dict(row))
        else:
            raise ValueError('Unexpected bound file location')
    for record in records:
        if record['path'] not in seen:
            if not record['path'].startswith(SOURCE):
                raise ValueError('Capability source record is outside the checkout')
            rows.append(dict(record))
    stage['bound_files'] = rows
    refresh_nested(stage, kit)
    review['kit_revision'] = revision
    return review


def unapproved(stage):
    stage['approved'] = False
    stage.pop('authorization_id', None)


def partner_recover(review):
    stage = stage_of(review)
    capability = stage['capability']
    if capability.get('phase') != 'partner' or not stage.get('plan_path') or not stage.get('plan_json_path'):
        raise ValueError('Partner continuation requires the saved partner execution review')
    capability['partner_resume_allowed'] = True
    capability['iam_recovery_allowed'] = False
    unapproved(stage)
    return review


def partner_diagnose(review):
    """Read-only inspection of a continuation; it can never authorize one."""
    stage = stage_of(review)
    if stage['capability'].get('phase') != 'partner' or not stage.get('plan_path'):
        raise ValueError('Partner diagnosis requires the saved partner execution review')
    stage['capability']['partner_diagnosis'] = True
    stage['capability'].pop('partner_resume_allowed', None)
    stage['capability']['iam_recovery_allowed'] = False
    unapproved(stage)
    return review


def partner_reconcile(review):
    """Verification-only recovery: seals the receipt from actual outcomes, runs no Job."""
    stage = stage_of(review)
    if stage['capability'].get('phase') != 'partner' or not stage.get('plan_path'):
        raise ValueError('Partner reconciliation requires the saved partner execution review')
    stage['capability'].pop('partner_resume_allowed', None)
    stage['capability'].pop('partner_diagnosis', None)
    stage['capability']['iam_recovery_allowed'] = False
    unapproved(stage)
    return review


def phase_plan(review, phase):
    """A planning review for a later phase, carrying no saved plan of its own."""
    if phase not in PHASE_SOURCES:
        raise ValueError('No planning recipe for this phase')
    stage = stage_of(review)
    if stage['capability'].get('phase') != PHASE_SOURCES[phase]:
        raise ValueError('This phase derives from a different reviewed bundle')
    stage['capability']['phase'] = phase
    stage['capability'].pop('partner_resume_allowed', None)
    stage['capability'].pop('partner_diagnosis', None)
    stage['capability']['iam_recovery_allowed'] = False
    unapproved(stage)
    clear_plan(stage)
    return review


def journey_review(review, diagnose=False, seed=False, fresh=False):
    """A verify-phase review for the browser journey only; it carries no plan and so can apply nothing."""
    stage = stage_of(review)
    if stage['capability'].get('phase') != 'verify':
        raise ValueError('The journey derives from a reviewed verify-phase bundle')
    stage['capability']['iam_recovery_allowed'] = False
    stage['journey_only'] = True
    if diagnose:
        stage['journey_diagnose'] = True
    if seed:
        stage['journey_seed_ida_salts'] = True
    if fresh:
        stage['journey_fresh_identity'] = True
    unapproved(stage)
    clear_plan(stage)
    return review


def services_prepare(review, bundle, fetch, deployed_lock):
    """Compile services inputs from the sealed licence handoff, keeping the deployed lock."""
    stage = stage_of(review)
    if (stage.get('esignet_preparation') or {}).get('initialization_handoff') != BUNDLE+HANDOFF:
        raise ValueError('Services preparation requires the reviewed compiler bundle')
    fetch('esignet-initialization-handoff.json', Path(bundle)/HANDOFF)
    replace_bound(stage, HANDOFF, bundle)
    deployed_lock(Path(bundle)/RETAINED_LOCK)
    replace_bound(stage, RETAINED_LOCK, bundle)
    stage['esignet_preparation']['retained_lock'] = BUNDLE+RETAINED_LOCK
    unapproved(stage)
    return review


def relocate(value):
    """Compiled paths point at the compiler's run directory; plans read them from the bundle."""
    if isinstance(value, dict):
        return {k: relocate(v) for k, v in value.items()}
    if isinstance(value, list):
        return [relocate(v) for v in value]
    if isinstance(value, str):
        # A chained run compiles under reference-logs/stepNN/commands/.
        found = GENERATED_PATTERN.match(value)
        if found:
            return BUNDLE+'esignet/'+value[found.end():]
    return value


def services_plan(review, bundle, fetch):
    """Bind compiled services inputs into the partner bundle, preserving every completed owner."""
    bundle = Path(bundle)
    stage = stage_of(review)
    capability = stage['capability']
    if capability.get('phase') != 'partner':
        raise ValueError('Services planning derives from the reviewed partner bundle')
    candidate = bundle/'services.candidate.tfvars.json'
    fetch('services.candidate.tfvars.json', candidate)
    variables = relocate(json.loads(candidate.read_bytes()))
    candidate.unlink()
    previous = json.loads((bundle/'mosip.tfvars.json').read_bytes())
    for key in ('configuration', 'applications', 'esignet_initializers'):
        if variables.get(key) != previous.get(key):
            raise ValueError('Services inputs would change completed '+key)
    for row in variables['esignet']['inputs'].values():
        relative = row['path'][len(BUNDLE+'esignet/'):]
        fetch(relative, bundle/'esignet'/relative)
        if digest((bundle/'esignet'/relative).read_bytes()) != row['sha256']:
            raise ValueError('Compiled service input differs from its candidate record')
        replace_bound(stage, 'esignet/'+relative, bundle)
    for name in COMPILED_FILES:
        fetch(name, bundle/'esignet'/name)
        replace_bound(stage, 'esignet/'+name, bundle)
    (bundle/'mosip.tfvars.json').write_text(json.dumps(variables, indent=2)+'\n')
    (bundle/'mosip.tfvars.json').chmod(0o600)
    replace_bound(stage, 'mosip.tfvars.json', bundle)
    stage['tfvars_sha256'] = digest((bundle/'mosip.tfvars.json').read_bytes())
    handoff = bundle/'esignet/initialization-handoff.json'
    capability.update(phase='services', iam_recovery_allowed=False,
                      initialization_handoff={'path': BUNDLE+'esignet/initialization-handoff.json', 'sha256': digest(handoff.read_bytes())})
    capability.pop('partner_resume_allowed', None)
    capability.pop('partner_diagnosis', None)
    if capability['lock']['sha256'] != digest((bundle/'esignet/extended-lock.json').read_bytes()):
        raise ValueError('Services inputs changed the artifact lock')
    unapproved(stage)
    clear_plan(stage)
    return review


FRESH_DROPPED = ('retained_seed', 'initialization_handoff', 'retained_lock')


def fetch_review(sha, name, bundle, fetch):
    """One earlier review's stage, digest-checked."""
    target = Path(bundle)/('.source-'+sha+'.json')
    fetch(sha, 'stage.json', target)
    raw = target.read_bytes(); target.unlink()
    if digest(raw) != sha:
        raise ValueError('Source review digest mismatch: '+name)
    return decode_json(raw)


def esignet_compile(review, bundle, detail, fetch, run_fetch=None):
    """A compiler review for eSignet on a freshly deployed MOSIP stage.

    detail: <MOSIP review>[x<dependencies or licensing run>x<first compile run>]. The MOSIP
    review's protected inputs replace the template's baseline. Without a handoff the
    capability gets fresh credentials; with one, the first compile's credentials and
    lock are retained so earlier phases stay unchanged.
    """
    match = re.fullmatch(r'([0-9a-f]{64})(?:x([0-9]+)x([0-9]+))?', detail)
    stage = stage_of(review)
    spec = stage.get('esignet_preparation')
    if not match or not spec or stage.get('capability'):
        raise ValueError('esignet-compile requires the compiler review and the deployed MOSIP review digest')
    mosip_review = fetch_review(match.group(1), 'mosip', bundle, fetch)
    mosip = plain_stage(mosip_review)
    if tuple(mosip_review['stages']) != ('mosip',) or mosip is None or mosip.get('tfvars_path') != spec['baseline_tfvars']:
        raise ValueError('esignet-compile requires the deployed MOSIP stage review')
    dropped = {spec.pop(key) for key in FRESH_DROPPED if spec.get(key)}
    rows = {r['path']: dict(r) for r in stage['bound_files'] if r['path'] not in dropped}
    for row in mosip['bound_files']:
        name = row['path'][len(BUNDLE):]
        if not row['path'].startswith(BUNDLE) or name in PLAN_FILES:
            continue
        local = Path(bundle)/name
        local.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fetch(match.group(1), name, local)
        if digest(local.read_bytes()) != row['sha256']:
            raise ValueError('Fetched MOSIP input differs from its review: '+name)
        rows[row['path']] = dict(row)
    if match.group(2):
        for source, name, key in ((match.group(2), 'esignet-initialization-handoff.json', 'initialization_handoff'),
                                  (match.group(3), 'esignet-inputs/credentials.json', 'retained_seed'),
                                  (match.group(3), 'esignet-inputs/extended-lock.json', 'retained_lock')):
            local = Path(bundle)/'bootstrap-inputs'/(key.replace('_', '-')+'.json')
            run_fetch(source)(name, local)
            spec[key] = BUNDLE+'bootstrap-inputs/'+local.name
            rows[spec[key]] = {'path': spec[key], 'sha256': digest(local.read_bytes()), 'private': True}
    stage['bound_files'] = sorted(rows.values(), key=lambda r: r['path'])
    stage['mosip_handoff'] = {'review_sha256': match.group(1), 'cluster_uids': mosip['bootstrap']['kubernetes']['cluster_uids']}
    unapproved(stage)
    return review


PHASE_TEMPLATE_FIELDS = ('baseline_contract', 'postgres', 'http', 'capacity_requirements', 'workload_contract', 'integration_scope')


def esignet_phase(review, bundle, detail, run_fetch, fetch, lineage):
    """Bind one compiled eSignet phase to the freshly deployed environment.

    detail: <prepare-esignet run>x<capacity run>x<phase template review>[x<IAM inspect run>][x<phase>].
    A phase name overrides the template's phase, for a phase with no template of its own.
    The compiled candidate supplies the phase variables, inputs and lock. The template
    supplies only the phase's live contracts; their cluster UIDs, support-host IPs,
    PostgreSQL admin password and lock digest are rebound to this deployment.
    """
    match = re.fullmatch(r'([0-9]+)x([0-9]+)x([0-9a-f]{64})(?:x([0-9]+))?(?:x([a-z]+))?', detail)
    compiler = stage_of(review)
    if not match or not compiler.get('esignet_preparation') or not compiler.get('mosip_handoff'):
        raise ValueError('esignet-phase derives from a fresh compiler review')
    if not re.fullmatch(r'[0-9a-f-]{36}', lineage or ''):
        raise ValueError('The MOSIP state lineage is required')
    bundle = Path(bundle)
    template = fetch_review(match.group(3), 'template', bundle, fetch)['stages']['mosip']
    tc = template['capability']
    phase = match.group(5) or tc['phase']
    from esignet_operation import PHASES
    if phase not in PHASES:
        raise ValueError('Unknown eSignet phase')
    compiled = run_fetch(match.group(1))
    target = bundle/'.candidate-stage.json'
    compiled('esignet-inputs/'+phase+'.candidate-stage.json', target)
    candidate = relocate(decode_json(target.read_bytes())); target.unlink()
    stage = candidate['stages']['mosip']
    rows = {r['path']: dict(r) for r in compiler['bound_files']}
    tfvars_name = 'esignet/'+phase+'.candidate.tfvars.json'
    for row in stage['bound_files']:
        path = row['path']
        if path.startswith(BUNDLE+'esignet/'):
            relative = path[len(BUNDLE+'esignet/'):]
            local = bundle/'esignet'/relative
            local.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            compiled('esignet-inputs/'+relative, local)
            if digest(local.read_bytes()) != row['sha256']:
                raise ValueError('Compiled eSignet input differs from its candidate record: '+relative)
            if path != BUNDLE+tfvars_name:
                rows[path] = dict(row)
        elif path.startswith(SOURCE):
            continue  # This commit's source records come from the rebind.
        elif path in rows and rows[path]['sha256'] != row['sha256']:
            raise ValueError('Compiled candidate binds a different input: '+path)
        else:
            rows[path] = dict(row)
    variables = relocate(json.loads((bundle/tfvars_name).read_bytes()))
    (bundle/tfvars_name).unlink()
    (bundle/'mosip.tfvars.json').write_text(json.dumps(variables, indent=2)+'\n'); (bundle/'mosip.tfvars.json').chmod(0o600)
    tfvars = {'path': BUNDLE+'mosip.tfvars.json', 'sha256': digest((bundle/'mosip.tfvars.json').read_bytes()), 'private': True}
    rows[tfvars['path']] = tfvars
    capacity = run_fetch(match.group(2))
    capacity('foundation-inventory.json', bundle/'inventory.json')
    rows[BUNDLE+'inventory.json'] = {'path': BUNDLE+'inventory.json', 'sha256': digest((bundle/'inventory.json').read_bytes()), 'private': True}
    # Old values from the template, new ones from this bundle.
    new_uids = compiler['mosip_handoff']['cluster_uids']
    # The reference runs two clusters; every selection profile runs the single Main cluster.
    clusters = ('main', 'observ') if operation_scope(review['environment'])['profile'] == 'rdi-reference' else ('main',)
    if set(new_uids) != set(clusters) or set(tc['guard']['clusters']) != set(clusters):
        raise ValueError('The eSignet phase template and the deployed MOSIP review must share the profile\'s cluster layout')
    replacements = [(re.compile(re.escape(tc['guard']['clusters'][c]['kube_system_uid'])), new_uids[c]) for c in clusters]
    for cluster in clusters:
        old = bundle/('.template-'+cluster+'.kubeconfig')
        fetch(match.group(3), cluster+'.kubeconfig', old)
        replacements.append((ip_pattern(api_ip(old.read_bytes())), api_ip((bundle/(cluster+'.kubeconfig')).read_bytes())))
        old.unlink()
    replacements.append((re.compile(re.escape(tc['lock']['sha256'])), stage['capability']['lock']['sha256']))
    new_password = admin_password(bundle, [r for r in rows.values() if r['path'] == BUNDLE+'postgres-services.conf'])
    names = set()
    for field in PHASE_TEMPLATE_FIELDS:
        def collect(value):
            if isinstance(value, dict):
                if isinstance(value.get('path'), str) and value['path'].startswith(BUNDLE): names.add(value['path'][len(BUNDLE):])
                for child in value.values(): collect(child)
        collect(tc.get(field))
    if 'http' in tc:
        names.update(r['path'][len(BUNDLE):] for r in template['bound_files'] if r['path'].startswith(tc['http']['artifacts']+'/'))
    if phase == 'iam' and match.group(4):
        run_fetch(match.group(4))('esignet-iam-change-plan.json', bundle/'iam-change-plan.json')
        rows[BUNDLE+'iam-change-plan.json'] = {'path': BUNDLE+'iam-change-plan.json', 'sha256': digest((bundle/'iam-change-plan.json').read_bytes()), 'private': True}
    for name in sorted(names):
        local = bundle/name
        local.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fetch(match.group(3), name, local)
        if name.endswith(TEXT_SUFFIXES):
            text = local.read_text()
            if name.endswith('.conf'):
                old_password = admin_password(bundle, [{'path': BUNDLE+name}])
                if old_password and new_password: text = text.replace(old_password, new_password)
            for pattern, new in replacements:
                text = pattern.sub(new, text)
            local.write_text(text)
        rows[BUNDLE+name] = {'path': BUNDLE+name, 'sha256': digest(local.read_bytes()), 'private': True}
    capability = stage['capability']
    for field in PHASE_TEMPLATE_FIELDS:
        if field in tc:
            capability[field] = copy.deepcopy(tc[field])
    if phase == 'iam' and match.group(4):
        capability.update(iam_change_plan={'path': BUNDLE+'iam-change-plan.json', 'sha256': rows[BUNDLE+'iam-change-plan.json']['sha256']}, iam_apply_allowed=True)
    record = lambda name: {'path': BUNDLE+name, 'sha256': rows[BUNDLE+name]['sha256']}
    capability.update(state_lineage=lineage, iam_recovery_allowed=False, guard={
        'account': ACCOUNT, 'region': REGION, 'inventory': record('inventory.json'), 'kubectl': record('tools/kubectl'),
        'clusters': {c: {'kubeconfig': record(c+'.kubeconfig'), 'kube_system_uid': new_uids[c]} for c in clusters}})
    refresh_bundle_refs(capability, bundle)
    stage.update(bound_files=sorted(rows.values(), key=lambda r: r['path']), tfvars_path=tfvars['path'], tfvars_sha256=tfvars['sha256'],
                 approved=False, capacity_apply_allowed=False)
    review['stages']['mosip'] = stage
    return review


def plan_execution(bundle, revision, fetch):
    """Bind a completed plan run's exact outputs into an unapproved execution review."""
    for name in PLAN_FILES+('proposed-stage.json',):
        fetch(name, Path(bundle)/name)
    raw = (Path(bundle)/'proposed-stage.json').read_bytes()
    (Path(bundle)/'proposed-stage.json').unlink()
    review = decode_json(raw)
    stage = stage_of(review)
    plan_raw = (Path(bundle)/'prepared-plan.json').read_bytes()
    if (review.get('kit_revision') != revision or stage.get('plan_sha256') != digest((Path(bundle)/'prepared.tfplan').read_bytes()) or
            stage.get('plan_json_sha256') != digest(plan_raw)):
        raise ValueError('Saved plan digest or source revision differs from the planning run')
    from esignet_operation import assert_phase_plan, assert_phase_inputs, initializer_scope
    from esignet_lifecycle import integration_targets
    from reference_runtime import assert_plan
    plan = json.loads(plan_raw)
    phase = stage['capability']['phase']
    environment = review['environment']
    assert_phase_plan(plan, phase, environment)
    assert_phase_inputs(plan, phase, environment, stage['capability']['lock'])
    with initializer_scope(phase):
        assert_plan(plan, stage['allowed_addresses'], False, environment,
                    integration_plan_targets=integration_targets(stage, environment))
    for name in PLAN_FILES:
        # A re-planned review already binds earlier plan files; bind the new ones.
        replace_bound(stage, name, bundle)
    stage.update(plan_path=BUNDLE+PLAN_FILES[0], plan_json_path=BUNDLE+PLAN_FILES[1], apply_timeout_seconds=APPLY_TIMEOUT_SECONDS)
    stage['capability']['iam_recovery_allowed'] = False
    unapproved(stage)
    return review


def destroy_sources(kit, environment=None):
    """Current-commit execution source for every teardown layer."""
    environment = environment or REF['id']
    kit = Path(kit)
    paths = set((kit/'scripts/operations').glob('*.py')) | set((kit/'scripts/operations').glob('*.sh'))
    for path in (kit/'terraform').rglob('*'):
        if (path.is_file() and (path.suffix == '.tf' or path.name == '.terraform.lock.hcl') and
                '.terraform' not in path.parts and 'upstream' not in path.relative_to(kit/'terraform').parts):
            paths.add(path)
    paths.update([kit/'upstream-lock.json', kit/'terraform/esignet-lock.json',
                  kit/'sandbox-kit.config.json', kit/'scripts/implementation/kit_environments.py',
                  kit/'.github/workflows/sandbox-kit-reference-stages.yml'])
    if operation_scope(environment)['profile'] != 'rdi-reference':
        paths.update((kit/'scripts/implementation').glob('*.py'))
        paths.update((kit/'terraform/profiles').glob('*.json'))
        paths.update((kit/'terraform/profiles/hackathon').glob('*.json'))
    return [{'path': SOURCE+str(p.relative_to(kit)), 'sha256': digest(p.read_bytes()), 'private': False} for p in sorted(paths)]


def adopt_stage(sha, name, bundle, fetch, environment=None):
    """Copy an earlier single-stage review's protected inputs into this bundle, byte-verified."""
    environment = environment or REF['id']
    target = Path(bundle)/('.source-'+sha+'.json')
    fetch(sha, 'stage.json', target)
    raw = target.read_bytes(); target.unlink()
    if digest(raw) != sha:
        raise ValueError('Source review digest mismatch: '+name)
    review = decode_json(raw)
    operation_scope(environment)
    if review.get('environment') != environment or tuple(review.get('stages', {})) != (name,):
        raise ValueError('Source review must be the single %s stage' % name)
    stage = review['stages'][name]
    for row in stage['bound_files']:
        if not row['path'].startswith(BUNDLE) or row['path'][len(BUNDLE):] in PLAN_FILES:
            continue
        local = Path(bundle)/row['path'][len(BUNDLE):]
        if local.exists():
            if digest(local.read_bytes()) != row['sha256']:
                raise ValueError('Teardown input paths collide with different bytes: '+row['path'][len(BUNDLE):])
            continue
        local.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fetch(sha, row['path'][len(BUNDLE):], local)
        if digest(local.read_bytes()) != row['sha256']:
            raise ValueError('Fetched teardown input differs from its review: '+row['path'][len(BUNDLE):])
    return stage


def disposal_stage(stage, guard, guard_rows, sources):
    rows = {r['path']: dict(r) for r in stage['bound_files'] if r['path'].startswith(BUNDLE) and r['path'][len(BUNDLE):] not in PLAN_FILES}
    for row in guard_rows + sources:
        if row['path'] in rows and rows[row['path']]['sha256'] != row['sha256']:
            raise ValueError('Conflicting teardown binding: '+row['path'])
        rows[row['path']] = dict(row)
    if not all(k in stage for k in DESTROY_KEEP):
        raise ValueError('Teardown stage requires its reviewed Terraform variables')
    result = {k: stage[k] for k in DESTROY_KEEP}
    result.update(bound_files=sorted(rows.values(), key=lambda r: r['path']), disposal=True, destroy_guard=copy.deepcopy(guard),
                  retained_addresses=[], capacity_apply_allowed=False, approved=False)
    return result


def destroy_prepare(review, bundle, detail, fetch, kit=KIT):
    """Compose one teardown review: current MOSIP capability inputs plus the latest platform and machines reviews."""
    if not re.fullmatch('[0-9a-f]{128}', detail):
        raise ValueError('destroy-prepare requires the platform and capacity review digests')
    plain = plain_stage(review) if tuple(review.get('stages', {})) == ('mosip',) else None
    if operation_scope(review['environment'])['profile'] == 'rdi-reference' and not (plain and plain.get('destroy_guard')):
        mosip = stage_of(review)
        guard = mosip['capability'].get('guard')
    elif operation_scope(review['environment'])['profile'] == 'rdi-reference':
        mosip, guard = plain, plain['destroy_guard']
    else:
        mosip = plain_stage(review)
        if tuple(review.get('stages', {})) != ('mosip',) or mosip is None:
            raise ValueError('Selection destroy requires the reviewed MOSIP source stage')
        guard = mosip.get('destroy_guard')
    if not isinstance(guard, dict) or set(guard) != {'account', 'region', 'inventory', 'kubectl', 'clusters'}:
        raise ValueError('The capability review must carry the live inspection contract')
    records = [guard['inventory'], guard['kubectl']] + [c['kubeconfig'] for c in guard['clusters'].values()]
    by_path = {r['path']: r for r in mosip['bound_files']}
    guard_rows = []
    for record in records:
        row = by_path.get(record['path'])
        if not row or row['sha256'] != record['sha256']:
            raise ValueError('Live inspection inputs must be bound by the capability review')
        guard_rows.append(dict(row))
    platform = adopt_stage(detail[:64], 'platform', bundle, fetch, review['environment'])
    capacity = adopt_stage(detail[64:], 'capacity', bundle, fetch, review['environment'])
    sources = destroy_sources(kit, review['environment'])
    stages = {'mosip': disposal_stage(mosip, guard, guard_rows, sources),
              'platform': disposal_stage(platform, guard, guard_rows, sources),
              'capacity': disposal_stage(capacity, guard, guard_rows, sources)}
    result = {k: v for k, v in review.items() if k not in ('stages',)}
    result['stages'] = stages
    return result


def destroy_execution(bundle, revision, fetch):
    """Bind one planning run's three saved disposal plans into an unapproved teardown review."""
    target = Path(bundle)/'proposed-stage.json'
    fetch('proposed-stage.json', target)
    review = decode_json(target.read_bytes()); target.unlink()
    stages = destroy_stages(review)
    if stages is None or review.get('kit_revision') != revision:
        raise ValueError('Teardown execution requires this commit\'s three-stage planning run')
    from reference_runtime import assert_plan
    if operation_scope(review['environment'])['profile'] == 'rdi-reference':
        from reference_capacity import validate_capacity
        capacity_check = lambda plan, addresses: validate_capacity(plan, addresses, True)
    else:
        from profile_capacity import validate_capacity
        capacity_check = lambda plan, addresses: validate_capacity(plan, addresses, review['environment'], True)
    (Path(bundle)/'destroy').mkdir(mode=0o700, exist_ok=True)
    disposed = [s.get('already_disposed') is True for s in stages]
    if all(disposed) or disposed != sorted(disposed, reverse=True):
        raise ValueError('Only leading layers can already be disposed, and something must remain to delete')
    for name, stage, empty in zip(DESTROY_STAGES, stages, disposed):
        files = {'plan': 'destroy-'+name+'.tfplan', 'plan_json': 'destroy-'+name+'-plan.json'}
        for field, file in files.items():
            local = Path(bundle)/'destroy'/file
            fetch(file, local)
            if digest(local.read_bytes()) != stage[field+'_sha256']:
                raise ValueError('Saved teardown plan differs from the planning run: '+name)
        plan = json.loads((Path(bundle)/'destroy'/files['plan_json']).read_bytes())
        if empty:
            if stage['allowed_addresses'] != [] or any(r.get('mode') == 'managed' for r in plan.get('resource_changes') or []):
                raise ValueError('An already disposed layer cannot plan resource changes: '+name)
        elif name == 'capacity':
            capacity_check(plan, stage['allowed_addresses'])
        else:
            if any(r.get('type', '').startswith('aws_') for r in plan['resource_changes']):
                raise ValueError('AWS owners are excluded from application/platform teardown')
            assert_plan(plan, stage['allowed_addresses'], True)
        if not empty and not stage['allowed_addresses']:
            raise ValueError('Teardown plan deletes nothing: '+name)
        stage['bound_files'] = [r for r in stage['bound_files'] if not r['path'].startswith(BUNDLE+'destroy/')] + [
            {'path': BUNDLE+'destroy/'+file, 'sha256': stage[field+'_sha256'], 'private': True} for field, file in files.items()]
        stage.update(plan_path=BUNDLE+'destroy/'+files['plan'], plan_json_path=BUNDLE+'destroy/'+files['plan_json'], apply_timeout_seconds=APPLY_TIMEOUT_SECONDS)
        unapproved(stage)
    return review


def inventory(review):
    return sorted({r['path'][len(BUNDLE):] for stage in all_stages(review) for r in stage['bound_files'] if r['path'].startswith(BUNDLE)})


def write_candidate(review, bundle, candidate):
    candidate = Path(candidate)
    if candidate.exists():
        raise ValueError('Use a fresh candidate directory')
    candidate.mkdir(mode=0o700, parents=True)
    names = inventory(review)
    for name in names:
        target = candidate/name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(Path(bundle)/name, target)
        target.chmod(0o600)
    raw = (json.dumps(review, indent=2)+'\n').encode()
    (candidate/'stage.json').write_bytes(raw)
    (candidate/'stage.json').chmod(0o600)
    return digest(raw), names


def aws(arguments, run=subprocess.run):
    result = run(['aws', '--region', REGION, '--no-cli-pager']+arguments, capture_output=True, check=False, timeout=600)
    if result.returncode:
        raise RuntimeError('Protected review transfer failed: '+arguments[0]+' '+arguments[1])
    return result.stdout


def publish(sha, candidate, run=subprocess.run):
    """Create the review prefix once and read back its exact inventory."""
    key = PREFIX+sha+'/'
    listing = ['s3api', 'list-objects-v2', '--bucket', BUCKET, '--expected-bucket-owner', ACCOUNT, '--prefix', key, '--output', 'json']
    if (json.loads(aws(listing, run) or b'{}').get('Contents')):
        raise ValueError('Review prefix already exists')
    aws(['s3', 'sync', str(candidate)+'/', 's3://'+BUCKET+'/'+key, '--sse', 'AES256', '--no-follow-symlinks', '--only-show-errors'], run)
    objects = json.loads(aws(listing, run) or b'{}').get('Contents', [])
    expected = {p.relative_to(candidate).as_posix(): p.stat().st_size for p in Path(candidate).rglob('*') if p.is_file()}
    if {o['Key'][len(key):]: o['Size'] for o in objects} != expected:
        raise RuntimeError('Published review inventory differs')
    return len(objects), sum(o['Size'] for o in objects)


def summary(review, sha, source_sha, action, recipe, counts):
    public_entry = public_entry_stage(review)
    if public_entry is not None:
        return {'review_sha256': sha, 'source_review_sha256': source_sha, 'action': action, 'recipe': recipe,
                'kit_revision': review['kit_revision'], 'stage': 'capacity',
                'public_entry_action': public_entry['public_entry_action'], 'approved': public_entry['approved'],
                'capacity_apply_allowed': False, 'has_saved_plan': bool(public_entry.get('plan_path')),
                'plan_sha256': public_entry.get('plan_sha256'), 'expires_at': review['expires_at'],
                'objects': counts[0], 'bytes': counts[1]}
    teardown = destroy_stages(review)
    if teardown:
        return {'review_sha256': sha, 'source_review_sha256': source_sha, 'action': action, 'recipe': recipe,
                'kit_revision': review['kit_revision'], 'teardown_stages': list(DESTROY_STAGES),
                'approved': all(s['approved'] for s in teardown),
                'capacity_apply_allowed': teardown[2]['capacity_apply_allowed'],
                'has_saved_plan': all(bool(s.get('plan_path')) for s in teardown),
                'deletes': {n: len(s.get('allowed_addresses') or []) for n, s in zip(DESTROY_STAGES, teardown)},
                'expires_at': review['expires_at'], 'objects': counts[0], 'bytes': counts[1]}
    plain = plain_stage(review)
    if plain is not None:
        return {'review_sha256': sha, 'source_review_sha256': source_sha, 'action': action, 'recipe': recipe,
                'kit_revision': review['kit_revision'], 'stage': tuple(review['stages'])[0], 'approved': plain['approved'],
                'capacity_apply_allowed': plain.get('capacity_apply_allowed'), 'has_saved_plan': bool(plain.get('plan_path')),
                'plan_sha256': plain.get('plan_sha256'), 'owners': len(plain.get('allowed_addresses') or []),
                'expires_at': review['expires_at'], 'objects': counts[0], 'bytes': counts[1]}
    stage = single_stage(review)
    capability = stage.get('capability') or {}
    return {'review_sha256': sha, 'source_review_sha256': source_sha, 'action': action, 'recipe': recipe,
            'kit_revision': review['kit_revision'], 'phase': capability.get('phase'), 'approved': stage['approved'],
            'lifecycle_action': stage.get('action'), 'lifecycle_instances': len(stage.get('retained_volumes') or {}),
            'partner_resume_allowed': capability.get('partner_resume_allowed') is True,
            'iam_recovery_allowed': capability.get('iam_recovery_allowed') is True,
            'has_saved_plan': bool(stage.get('plan_path')), 'plan_sha256': stage.get('plan_sha256'),
            'expires_at': review['expires_at'], 'objects': counts[0], 'bytes': counts[1]}


def prepare(review, recipe, bundle, candidate, revision, now, source_records, fetch_for=None, run=subprocess.run, deployed_lock=None, review_fetch=None, public_entry_key=None):
    match = re.fullmatch(r'(partner-recover|partner-diagnose|partner-reconcile|plan-execution|phase-plan|services-prepare|services-plan|journey-diagnose|journey-ida-salts|journey-fresh-identity|journey-repair|journey|lifecycle-pause|lifecycle-resume|destroy-prepare|destroy-execution|stage-rebind|stage-execution|hosts-prepare|capacity-reapply|public-entry-smoke-create|public-entry-smoke-cleanup|public-entry-prepare|public-entry-publish|public-entry-unpublish|public-entry-destroy|public-entry-close|teardown-handoff|cluster-handoff|observation-recover|mosip-complete|esignet-compile|esignet-phase):?([a-z0-9]*)', recipe)
    if not match:
        raise ValueError('Unknown review recipe')
    name, detail = match.groups()
    if name in ('public-entry-smoke-create', 'public-entry-smoke-cleanup'):
        review = public_entry_prepare(review, name.removeprefix('public-entry-'), bundle, revision)
    elif name in ('public-entry-prepare', 'public-entry-publish', 'public-entry-unpublish', 'public-entry-destroy', 'public-entry-close'):
        if name != 'public-entry-unpublish' and not re.fullmatch('[0-9]{1,20}', detail):
            raise ValueError('Prepare, publish and destroy need the run that holds the retained deployment outputs')
        review = public_entry_production(review, name.removeprefix('public-entry-'), bundle, revision,
                                         fetch_for(detail) if detail else None, public_entry_key)
    elif name in ('observation-recover', 'mosip-complete'):
        def fetch_record(key, target):
            aws(['s3', 'cp', 's3://'+BUCKET+'/'+key, str(target), '--only-show-errors'], run)
            target.chmod(0o600)
        def record_time(key):
            head = json.loads(aws(['s3api', 'head-object', '--bucket', BUCKET, '--key', key, '--expected-bucket-owner', ACCOUNT, '--output', 'json'], run))
            return chain_stage_output.object_time(head['LastModified'])
        review = started_recover(review, bundle, fetch_record, name=name.split('-')[0], record_time=record_time)
        review['kit_revision'] = revision
    elif name == 'cluster-handoff':
        def object_time(run_id, name):
            head = json.loads(aws(['s3api', 'head-object', '--bucket', BUCKET, '--key', RUNS+run_id+'/commands/'+name,
                                   '--expected-bucket-owner', ACCOUNT, '--output', 'json'], run))
            return chain_stage_output.object_time(head['LastModified'])
        review = cluster_handoff(review, bundle, detail, fetch_for, live_cluster_uid, object_time=object_time, now=now)
        review['kit_revision'] = revision
    elif name == 'hosts-prepare':
        found = re.fullmatch(r'([0-9]+)(?:x(observ|nginx))?', detail)
        if not found:
            raise ValueError('hosts-prepare requires the numeric capacity deploy run id')
        review = hosts_prepare(review, bundle, fetch_for(found.group(1)), now, initialize=found.group(2) or 'all')
        review['kit_revision'] = revision
    elif name == 'stage-rebind':
        review = stage_rebind(review)
        review['kit_revision'] = revision
    elif name == 'capacity-reapply':
        review = capacity_reapply(review)
        review['kit_revision'] = revision
    elif name == 'teardown-handoff':
        review = teardown_handoff(review, bundle, detail, fetch_for, live_cluster_uid)
        review['kit_revision'] = revision
    elif name == 'stage-execution':
        if not detail.isdigit():
            raise ValueError('stage-execution requires a numeric plan run id')
        review = stage_execution(bundle, revision, fetch_for(detail))
    elif name == 'destroy-prepare':
        review = destroy_prepare(review, bundle, detail, review_fetch)
        review['kit_revision'] = revision
    elif name == 'destroy-execution':
        if not detail.isdigit():
            raise ValueError('destroy-execution requires a numeric plan run id')
        review = destroy_execution(bundle, revision, fetch_for(detail))
    elif name in ('lifecycle-pause', 'lifecycle-resume'):
        if detail and not detail.isdigit():
            raise ValueError(name+' takes only a numeric capacity deploy run id')
        describe = lambda ids: json.loads(aws(['ec2', 'describe-instances', '--instance-ids', *ids, '--output', 'json'], run))
        review = lifecycle_review(review, KIT, bundle, revision, name.split('-')[1],
                                  fetch=fetch_for(detail) if detail else None, describe=describe)
    elif name == 'plan-execution':
        if not detail.isdigit():
            raise ValueError('plan-execution requires a numeric plan run id')
        review = plan_execution(bundle, revision, fetch_for(detail))
    else:
        review = rebind(review, KIT, bundle, revision, source_records)
        if name == 'partner-recover':
            review = partner_recover(review)
        elif name == 'partner-diagnose':
            review = partner_diagnose(review)
        elif name == 'partner-reconcile':
            review = partner_reconcile(review)
        elif name in ('journey', 'journey-diagnose', 'journey-ida-salts', 'journey-fresh-identity', 'journey-repair'):
            review = journey_review(review, diagnose=name in ('journey-diagnose', 'journey-ida-salts'),
                                    seed=name in ('journey-ida-salts', 'journey-repair'),
                                    fresh=name in ('journey-fresh-identity', 'journey-repair'))
        elif name == 'esignet-compile':
            review = esignet_compile(review, bundle, detail, review_fetch, fetch_for)
        elif name == 'esignet-phase':
            state = json.loads(aws(['s3', 'cp', 's3://'+BUCKET+'/environments/'+review['environment']+'/mosip/terraform.tfstate', '-'], run))
            review = esignet_phase(review, bundle, detail, fetch_for, review_fetch, state.get('lineage'))
        elif name in ('services-prepare', 'services-plan'):
            if not detail.isdigit():
                raise ValueError(name+' requires a numeric source run id')
            fetch = fetch_for(detail)
            if name == 'services-prepare':
                review = services_prepare(review, bundle, fetch, deployed_lock)
            else:
                review = services_plan(review, bundle, lambda n, t: fetch('esignet-inputs/'+n, t))
        else:
            review = phase_plan(review, detail)
    review['expires_at'] = (now+datetime.timedelta(hours=VALIDITY_HOURS)).isoformat()
    sha, _ = write_candidate(review, bundle, candidate)
    return review, sha, publish(sha, candidate, run)


def approve(review, authorization, bundle, candidate, revision, now, run=subprocess.run):
    if not re.fullmatch(r'user-[0-9]{4}-[0-9]{2}-[0-9]{2}-[a-z0-9-]{1,60}', authorization):
        raise ValueError('Explicit user authorization identifier required')
    teardown = destroy_stages(review)
    if teardown:
        if (review.get('kit_revision') != revision or any(s.get('approved') is not False or not s.get('plan_path') for s in teardown) or
                now >= datetime.datetime.fromisoformat(review['expires_at'])):
            raise ValueError('Only an unexpired, unapproved teardown candidate with saved plans can be approved')
        for stage in teardown:
            stage.update(approved=True, authorization_id=authorization)
        # Machine disposal is the one capacity apply this review authorizes.
        teardown[2]['capacity_apply_allowed'] = True
        sha, _ = write_candidate(review, bundle, candidate)
        return review, sha, publish(sha, candidate, run)
    public_entry = public_entry_stage(review)
    if public_entry is not None:
        if (review.get('kit_revision') != revision or public_entry.get('approved') is not False or
                not public_entry.get('plan_path') or now >= datetime.datetime.fromisoformat(review['expires_at'])):
            raise ValueError('Only an unexpired, unapproved public-entry plan at this commit can be approved')
        public_entry.update(approved=True, authorization_id=authorization, capacity_apply_allowed=False)
        sha, _ = write_candidate(review, bundle, candidate)
        return review, sha, publish(sha, candidate, run)
    plain = plain_stage(review)
    if plain is not None:
        name = tuple(review['stages'])[0]
        needs_plan = name not in ('hosts', 'rancher')
        if (review.get('kit_revision') != revision or plain.get('approved') is not False or (needs_plan and not plain.get('plan_path')) or
                now >= datetime.datetime.fromisoformat(review['expires_at'])):
            raise ValueError('Only an unexpired, unapproved stage candidate at this commit can be approved')
        plain.update(approved=True, authorization_id=authorization)
        if name == 'hosts':
            approve_host_review(plain, authorization, bundle)
        if name == 'capacity':
            plain['capacity_apply_allowed'] = True  # The authorization names this machine deployment.
        sha, _ = write_candidate(review, bundle, candidate)
        return review, sha, publish(sha, candidate, run)
    stage = single_stage(review)
    if (review.get('kit_revision') != revision or stage.get('approved') is not False or
            not (stage.get('plan_path') or stage.get('journey_only') is True or stage.get('action') in ('pause', 'resume')) or
            now >= datetime.datetime.fromisoformat(review['expires_at'])):
        raise ValueError('Only an unexpired, unapproved candidate at this commit can be approved')
    stage.update(approved=True, authorization_id=authorization)
    sha, _ = write_candidate(review, bundle, candidate)
    return review, sha, publish(sha, candidate, run)


def main():
    global PREFIX, RUNS, BUCKET, ACCOUNT, REGION
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--action', choices=('prepare-review', 'approve-review'), required=True)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--review-sha256', required=True)
    parser.add_argument('--recipe', required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', default='')
    args = parser.parse_args()
    raw = (args.bundle/'stage.json').read_bytes()
    if digest(raw) != args.review_sha256:
        raise ValueError('Stage review digest mismatch')
    revision = subprocess.check_output(['git', '-C', str(KIT), 'rev-parse', 'HEAD'], text=True).strip()
    now = datetime.datetime.now(datetime.timezone.utc)
    review = decode_json(raw)
    scope = operation_scope(args.environment)
    if review.get('environment') != args.environment or os.environ.get('KIT_OPERATION_GUARD') != 'environment/' + args.environment:
        raise ValueError('Review preparation requires the matching registered environment guard')
    PREFIX = 'environments/' + args.environment + '/reviews/stages/'
    RUNS = 'environments/' + args.environment + '/runs/'
    BUCKET, ACCOUNT, REGION = scope['bucket'], scope['account'], scope['region']

    def fetch_for(run_id):
        def fetch(name, target):
            aws(['s3', 'cp', 's3://'+BUCKET+'/'+RUNS+run_id+'/commands/'+name, str(target), '--only-show-errors'])
            target.chmod(0o600)
        return fetch

    def review_fetch(sha, name, target):
        if not re.fullmatch('[0-9a-f]{64}', sha) or name.startswith('/') or '..' in Path(name).parts:
            raise ValueError('Exact review object required')
        aws(['s3', 'cp', 's3://'+BUCKET+'/'+PREFIX+sha+'/'+name, str(target), '--only-show-errors'])
        target.chmod(0o600)

    def deployed_lock(target):
        aws(['s3', 'cp', 's3://'+BUCKET+'/'+PREFIX+DEPLOYED_REVIEW+'/esignet/extended-lock.json', str(target), '--only-show-errors'])
        target.chmod(0o600)

    if args.action == 'prepare-review':
        from esignet_operation import source_records
        from esignet_preparation import preparation_sources
        records = source_records(args.environment)
        seen = {r['path'] for r in records}
        records += [{'path': str(p), 'sha256': digest(p.read_bytes()), 'private': False} for p in sorted(preparation_sources()) if str(p) not in seen]
        review, sha, counts = prepare(review, args.recipe, args.bundle, args.candidate, revision, now, records, fetch_for,
                                      deployed_lock=deployed_lock, review_fetch=review_fetch,
                                      public_entry_key=lambda: chain_ssh_key(args.environment, args.chain_id))
    else:
        review, sha, counts = approve(review, args.recipe, args.bundle, args.candidate, revision, now)
    args.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    result = summary(review, sha, args.review_sha256, args.action, args.recipe, counts)
    (args.work/'review-result.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result))


if __name__ == '__main__':
    raise SystemExit(main())

"""Authoritative evidence for an expired-authorization cleanup apply (PROPOSED, not wired into any workflow).

Three things are derived here, and none is supplied by the caller:

* **Plan facts**, from the exact saved plan. The approval names a review digest; the review names the saved-plan digest and
  the digest of the plan's JSON export; the facts are read from those exact bytes. Any digest that differs, or any change
  other than a delete, refuses.
* **A live inventory snapshot**, read from AWS by tag and name at the moment of the check (`observe`), never from the plan
  and never from a chain record. A resource in the plan must also be present in the snapshot and carry owned tags there.
* **An ownership verdict** per resource, from the real tag model (see `tag_class`) and, for resources that carry no tags
  (DNS records, volume attachments), from what they name.

The tag model. The environment contract stamps every environment-owned resource with `KitEnvironment=<environment>`,
`KitSharedBase=<the registered shared base>`, `KitProfile`, `ManagedBy=mosip-sandbox-kit`, `created-by-sandbox-kit=true`
and `sandbox-kit-environment=<environment>-sandbox-kit`. So `KitSharedBase` alone does not mean shared. Shared-base resources
carry `KitSharedBase` without this environment's `KitEnvironment` (often with `KitRole=wireguard`, `KitOwner=shared-base`
or `sandbox-kit-environment=shared-sandbox-kit`). `destroy_guard.validate_disposal_policy` uses the same distinction.
"""
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
import kit_environments as ke

FRESHNESS = dt.timedelta(minutes=15)
# Inside the chain's own clusters: destroyed with the cluster, no AWS identity to own.
CLUSTER_PREFIXES = ('kubernetes_', 'helm_', 'kubectl_', 'random_', 'tls_', 'null_', 'local_', 'time_', 'terraform_data')
TAGGED = frozenset({'aws_instance', 'aws_ebs_volume', 'aws_security_group', 'aws_eip', 'aws_key_pair'})
SHARED_OWNERS = frozenset({'shared-base', 'bootstrap'})


class EvidenceRefused(ValueError):
    """Carries a fixed reason label."""


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def context(config, environment):
    """What the registered configuration says belongs to this environment."""
    return {'environment': environment, 'shared_base_id': config['shared_base']['id'],
            'key_name': ke.foundation_key_name(environment),
            'zone_id': config.get('dns', {}).get('hosted_zone_id'),
            'domain': environment + '.' + config['dns']['dns_suffix']}


def tag_class(tags, ctx):
    """'owned', 'shared' or 'foreign' for one resource's tags. Anything that cannot be shown owned is not owned."""
    tags = tags or {}
    environment = ctx['environment']
    shared = (tags.get('KitRole') == 'wireguard' or tags.get('sandbox-kit-environment') == 'shared-sandbox-kit'
              or tags.get('KitOwner') in SHARED_OWNERS
              or (tags.get('KitSharedBase') and tags.get('KitEnvironment') != environment))
    if shared:
        return 'shared'
    if tags.get('KitEnvironment') != environment:
        return 'foreign'
    # Owned tags may carry the registered shared base id (the contract adds it); another base is not this environment's.
    if tags.get('KitSharedBase') not in (None, ctx['shared_base_id']):
        return 'foreign'
    if tags.get('ManagedBy') not in (None, 'mosip-sandbox-kit'):
        return 'foreign'
    if tags.get('sandbox-kit-environment') not in (None, environment + '-sandbox-kit'):
        return 'foreign'
    return 'owned'


def _tags(value):
    """EC2 returns [{'Key', 'Value'}]; a Terraform plan returns a mapping."""
    if isinstance(value, list):
        return {t['Key']: t['Value'] for t in value if isinstance(t, dict) and 'Key' in t}
    return value if isinstance(value, dict) else {}


def _dns_name(name):
    return str(name or '').lower().rstrip('.').replace('\\052', '*')


def extract_facts(review_bytes, plan_json_bytes, review_sha256, plan_sha256, revision):
    """The facts of the exact saved plan the approval names, or EvidenceRefused."""
    if sha256(review_bytes) != review_sha256:
        raise EvidenceRefused('review_digest')
    review = json.loads(review_bytes)
    if review.get('plan_sha256') != plan_sha256 or review.get('kit_revision') != revision:
        raise EvidenceRefused('review_binding')
    if sha256(plan_json_bytes) != review.get('plan_json_sha256'):
        raise EvidenceRefused('plan_json_digest')
    plan = json.loads(plan_json_bytes)
    changes = plan.get('resource_changes')
    if not isinstance(changes, list) or not str(plan.get('format_version', '')).startswith('1.'):
        raise EvidenceRefused('plan_shape')
    facts = []
    for row in changes:
        if row.get('mode') != 'managed':
            continue
        change = row.get('change') or {}
        if change.get('actions') != ['delete']:
            raise EvidenceRefused('not_destroy_only')
        before = change.get('before') or {}
        facts.append({'address': row.get('address'), 'type': row.get('type'), 'action': 'delete', 'id': before.get('id'),
                      'tags': _tags(before.get('tags_all') or before.get('tags')),
                      'zone_id': before.get('zone_id'), 'name': before.get('name'), 'record_type': before.get('type'),
                      'volume_id': before.get('volume_id'), 'instance_id': before.get('instance_id'),
                      'key_name': before.get('key_name')})
    if not facts:
        raise EvidenceRefused('empty_plan')
    return {'facts': facts, 'digest': digest(facts), 'review': review}


def observe(environment, config, aws, now):
    """The environment's live resources with their tags, straight from AWS (read-only calls only)."""
    tag_filter = 'Name=tag:KitEnvironment,Values=' + environment
    ids = {}
    for reservation in aws('ec2', 'describe-instances', '--filters', tag_filter)['Reservations']:
        for item in reservation['Instances']:
            if item['State']['Name'] != 'terminated':
                ids[item['InstanceId']] = {'type': 'aws_instance', 'tags': _tags(item.get('Tags'))}
    for item in aws('ec2', 'describe-volumes', '--filters', tag_filter)['Volumes']:
        ids[item['VolumeId']] = {'type': 'aws_ebs_volume', 'tags': _tags(item.get('Tags'))}
    for item in aws('ec2', 'describe-security-groups', '--filters', tag_filter)['SecurityGroups']:
        ids[item['GroupId']] = {'type': 'aws_security_group', 'tags': _tags(item.get('Tags'))}
    for item in aws('ec2', 'describe-addresses', '--filters', tag_filter)['Addresses']:
        ids[item.get('AllocationId', '?')] = {'type': 'aws_eip', 'tags': _tags(item.get('Tags'))}
    for item in aws('ec2', 'describe-key-pairs')['KeyPairs']:
        if item['KeyName'] == ke.foundation_key_name(environment) or _tags(item.get('Tags')).get('KitEnvironment') == environment:
            ids[item['KeyName']] = {'type': 'aws_key_pair', 'tags': _tags(item.get('Tags'))}
    ctx = context(config, environment)
    dns = []
    if ctx['zone_id']:
        listed = aws('route53', 'list-resource-record-sets', '--hosted-zone-id', ctx['zone_id'],
                     '--start-record-name', ctx['domain'], '--max-items', '50').get('ResourceRecordSets', [])
        dns = sorted(_dns_name(r['Name']) + ' ' + r['Type'] for r in listed
                     if _dns_name(r['Name']) == ctx['domain'] or _dns_name(r['Name']).endswith('.' + ctx['domain']))
    return {'environment': environment, 'observed_at': now.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'ids': ids, 'dns': dns}


def check_fresh(snapshot, environment, now):
    if snapshot.get('environment') != environment or not isinstance(snapshot.get('ids'), dict):
        raise EvidenceRefused('inventory_scope')
    observed = dt.datetime.fromisoformat(snapshot['observed_at'][:-1] + '+00:00')
    if not now - FRESHNESS <= observed <= now:
        raise EvidenceRefused('inventory_stale')


def verify_facts(facts, ctx, snapshot):
    """Every fact must be destroy-only, of a known type, owned by this environment, and present in the live snapshot."""
    live = snapshot['ids']

    def live_owned(resource_id, kind=None):
        entry = live.get(resource_id)
        if entry is None or (kind and entry['type'] != kind) or tag_class(entry['tags'], ctx) != 'owned':
            raise EvidenceRefused('not_owned_live')

    for fact in facts:
        kind = fact['type']
        if fact['action'] != 'delete':
            raise EvidenceRefused('not_destroy_only')
        if kind in TAGGED:
            if tag_class(fact['tags'], ctx) != 'owned':
                raise EvidenceRefused('shared_or_foreign')
            if kind == 'aws_key_pair' and (fact.get('id') or fact.get('key_name')) != ctx['key_name']:
                raise EvidenceRefused('key_pair_name')
            live_owned(fact['id'] if kind != 'aws_key_pair' else (fact.get('id') or fact.get('key_name')), kind)
        elif kind == 'aws_volume_attachment':
            live_owned(fact['volume_id'], 'aws_ebs_volume')
            live_owned(fact['instance_id'], 'aws_instance')
        elif kind == 'aws_route53_record':
            name = _dns_name(fact['name'])
            if (not ctx['zone_id'] or fact['zone_id'] != ctx['zone_id']
                    or not (name == ctx['domain'] or name.endswith('.' + ctx['domain']))
                    or (name + ' ' + str(fact['record_type'])) not in snapshot['dns']):
                raise EvidenceRefused('dns_not_owned')
        elif kind.startswith(CLUSTER_PREFIXES):
            continue
        else:
            raise EvidenceRefused('unknown_type')
    return True

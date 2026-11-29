"""Representative plan JSON and live AWS answers for the cleanup evidence tests (real tag model, real resource types)."""
import copy
import datetime as dt
import json
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import cleanup_evidence as ce
import kit_environments as ke

ZONE = 'Z0CLEANUPTEST'


def config():
    value = copy.deepcopy(ke.load())
    value.setdefault('dns', {})['hosted_zone_id'] = ZONE
    return value


def environment(cfg):
    return next(e for e, v in cfg['environments'].items() if v['profile'] == 'hackathon')


def contract_tags(cfg, env, **extra):
    """What module.environment.contract.tags puts on an environment-owned resource, KitSharedBase included."""
    tags = {'KitEnvironment': env, 'KitSharedBase': cfg['shared_base']['id'], 'KitProfile': 'hackathon-small',
            'ManagedBy': 'mosip-sandbox-kit', 'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': env + '-sandbox-kit'}
    tags.update(extra)
    return tags


def shared_tags(cfg):
    """A shared-base resource: the base id and a role, never this environment."""
    return {'KitSharedBase': cfg['shared_base']['id'], 'KitRole': 'wireguard', 'KitOwner': 'shared-base',
            'Name': 'sandboxkit-wireguard', 'sandbox-kit-environment': 'shared-sandbox-kit'}


def change(address, kind, before, actions=('delete',), mode='managed'):
    return {'address': address, 'mode': mode, 'type': kind, 'name': address.split('.')[-1],
            'change': {'actions': list(actions), 'before': before, 'after': None}}


def machines_changes(cfg, env):
    ctx = ce.context(cfg, env)
    owned = contract_tags(cfg, env)
    return [
        change('aws_instance.host["control"]', 'aws_instance', {'id': 'i-0control', 'tags': {'Name': 'control', 'KitRoles': 'control'},
                                                                'tags_all': dict(owned, Name='control', KitRoles='control')}),
        change('aws_ebs_volume.data["control"]', 'aws_ebs_volume', {'id': 'vol-0data', 'tags_all': dict(owned, Name='control-data')}),
        change('aws_volume_attachment.data["control"]', 'aws_volume_attachment',
               {'id': 'vai-1234', 'volume_id': 'vol-0data', 'instance_id': 'i-0control', 'device_name': '/dev/sdf'}),
        change('aws_key_pair.foundation', 'aws_key_pair', {'id': ke.foundation_key_name(env), 'key_name': ke.foundation_key_name(env), 'tags_all': owned}),
        change('aws_security_group.foundation', 'aws_security_group', {'id': 'sg-0foundation', 'tags_all': owned}),
        change('aws_route53_record.environment["apex"]', 'aws_route53_record',
               {'id': ZONE + '_' + ctx['domain'] + '_A', 'zone_id': ZONE, 'name': ctx['domain'], 'type': 'A'}),
        change('aws_route53_record.environment["wild"]', 'aws_route53_record',
               {'id': ZONE + '_*.' + ctx['domain'] + '_A', 'zone_id': ZONE, 'name': '*.' + ctx['domain'], 'type': 'A'}),
        change('helm_release.istio', 'helm_release', {'id': 'istio', 'name': 'istio'}),
    ]


def plan_bytes(changes):
    return json.dumps({'format_version': '1.2', 'terraform_version': '1.9.0', 'resource_changes': changes}, sort_keys=True).encode()


def review_bytes(plan_json, plan_sha256, revision, **over):
    review = {'plan_sha256': plan_sha256, 'plan_json_sha256': ce.sha256(plan_json), 'kit_revision': revision, 'disposal': True}
    review.update(over)
    return json.dumps(review, sort_keys=True).encode()


def fake_aws(cfg, env, *, extra_instances=(), drop=(), retag=None):
    """Answers shaped like `aws ... --output json` for the environment's own resources (and, optionally, impostors)."""
    ctx = ce.context(cfg, env)
    tags = lambda t: [{'Key': k, 'Value': v} for k, v in t.items()]
    owned = contract_tags(cfg, env)
    retag = retag or {}
    ids = {'i-0control': tags(retag.get('i-0control', owned)), 'vol-0data': tags(retag.get('vol-0data', owned)),
           'sg-0foundation': tags(retag.get('sg-0foundation', owned)), ke.foundation_key_name(env): tags(retag.get(ke.foundation_key_name(env), owned))}

    def aws(*args):
        service, call = args[0], args[1]
        if call == 'describe-instances':
            rows = [{'InstanceId': 'i-0control', 'State': {'Name': 'running'}, 'Tags': ids['i-0control']}] if 'i-0control' not in drop else []
            rows += [{'InstanceId': i, 'State': {'Name': 'running'}, 'Tags': tags(t)} for i, t in extra_instances]
            return {'Reservations': [{'Instances': rows}]}
        if call == 'describe-volumes':
            return {'Volumes': [] if 'vol-0data' in drop else [{'VolumeId': 'vol-0data', 'Tags': ids['vol-0data']}]}
        if call == 'describe-security-groups':
            return {'SecurityGroups': [{'GroupId': 'sg-0foundation', 'Tags': ids['sg-0foundation']}]}
        if call == 'describe-addresses':
            return {'Addresses': []}
        if call == 'describe-key-pairs':
            return {'KeyPairs': [{'KeyName': ke.foundation_key_name(env), 'Tags': ids[ke.foundation_key_name(env)]},
                                 {'KeyName': ke.foundation_key_name('some-other-env'), 'Tags': tags(contract_tags(cfg, 'some-other-env'))},
                                 {'KeyName': 'other-key', 'Tags': []}]}
        if call == 'list-resource-record-sets':
            return {'ResourceRecordSets': [{'Name': ctx['domain'] + '.', 'Type': 'A'}, {'Name': '\\052.' + ctx['domain'] + '.', 'Type': 'A'},
                                           {'Name': 'vpn.shared.example.org.', 'Type': 'A'}]}
        raise AssertionError('unexpected AWS call ' + ' '.join(args[:2]))
    return aws


NOW = dt.datetime(2026, 11, 21, 12, 0, tzinfo=dt.timezone.utc)

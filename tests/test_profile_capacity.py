"""Selection capacity allows only the two registered hosts and two retained disks."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from profile_capacity import validate_capacity, capacity_stage, lifecycle
from tests.test_profile_cluster import inventory

ENV = 'hackathon-small'


def plan():
    tags = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': ENV + '-sandbox-kit',
            'KitEnvironment': ENV}
    rows = []
    def add(address, kind, value):
        rows.append({'address': address, 'type': kind, 'mode': 'managed',
                     'change': {'actions': ['create'], 'after': dict(value, tags=dict(value.get('tags', tags)))}})
    for group, instance_type, root_gib in (('main-control', 'r6a.2xlarge', 96), ('main-support', 't3a.large', 24)):
        name = ENV + '-' + group + '-1'
        value = {'tags': dict(tags, Name=name), 'volume_tags': dict(tags), 'ami': 'ami-00000000000000001',
                 'instance_type': instance_type, 'associate_public_ip_address': False,
                 'root_block_device': [{'encrypted': True, 'volume_size': root_gib, 'volume_type': 'gp3',
                                        'delete_on_termination': True}], 'metadata_options': [{'http_tokens': 'required'}]}
        add('module.foundation[0].aws_instance.host["%s"]' % name, 'aws_instance', value)
    for disk in ('nfs', 'postgres'):
        name = ENV + '-main-support-1/' + disk
        add('module.foundation[0].aws_ebs_volume.data["%s"]' % name, 'aws_ebs_volume',
            {'tags': dict(tags, KitHost=ENV + '-main-support-1', KitDataRole=disk),
             'size': 64, 'type': 'gp3', 'encrypted': True})
        add('module.foundation[0].aws_volume_attachment.data["%s"]' % name, 'aws_volume_attachment', {})
    add('aws_key_pair.foundation[0]', 'aws_key_pair', {})
    add('aws_security_group.foundation[0]', 'aws_security_group', {})
    return {'resource_changes': rows}


ZONE = 'ZEXAMPLE12345'
OWNED = {'zone_id': ZONE, 'names': {ENV + '.sandbox.fixture.invalid', '*.' + ENV + '.sandbox.fixture.invalid'}}


def with_dns(base=None, actions=('create',)):
    value = copy.deepcopy(base or plan())
    for key, name in (('apex', ENV + '.sandbox.fixture.invalid'), ('wildcard', '*.' + ENV + '.sandbox.fixture.invalid')):
        value['resource_changes'].append({'address': 'aws_route53_record.environment["%s"]' % key, 'type': 'aws_route53_record',
                                          'mode': 'managed', 'change': {'actions': list(actions), 'after': {
                                              'name': name, 'type': 'A', 'ttl': 60, 'zone_id': ZONE}}})
    return value


class ProfileCapacityDns(unittest.TestCase):
    def setUp(self):
        patcher = patch('profile_capacity.dns_records', return_value=OWNED)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_two_configured_records_are_accepted_with_the_machines(self):
        good = with_dns()
        addresses = [row['address'] for row in good['resource_changes']]
        self.assertEqual(len(validate_capacity(good, addresses, ENV)), 10)

    def test_a_missing_extra_or_altered_record_is_refused(self):
        good = with_dns()
        addresses = [row['address'] for row in good['resource_changes']]
        for label, edit in (('name', lambda r: r.update(name='other.sandbox.fixture.invalid')),
                            ('zone', lambda r: r.update(zone_id='Z999999999')),
                            ('ttl', lambda r: r.update(ttl=300)), ('type', lambda r: r.update(type='CNAME'))):
            bad = copy.deepcopy(good)
            edit(bad['resource_changes'][-1]['change']['after'])
            with self.subTest(label), self.assertRaises(ValueError):
                validate_capacity(bad, addresses, ENV)
        short = copy.deepcopy(good)
        short['resource_changes'].pop()
        with self.assertRaises(ValueError):
            validate_capacity(short, [row['address'] for row in short['resource_changes']], ENV)
        with patch('profile_capacity.dns_records', return_value=None), self.assertRaises(ValueError):
            validate_capacity(good, addresses, ENV)

    def test_reapply_may_only_add_the_records(self):
        existing = plan()
        for row in existing['resource_changes']:
            row['change']['actions'] = ['no-op']
        good = with_dns(existing)
        addresses = [row['address'] for row in good['resource_changes']]
        self.assertEqual(len(validate_capacity(good, addresses, ENV, reapply=True)), 10)
        grown = copy.deepcopy(good)
        grown['resource_changes'][0]['change']['actions'] = ['create']
        with self.assertRaises(ValueError):
            validate_capacity(grown, addresses, ENV, reapply=True)
        with self.assertRaises(ValueError):  # a first deployment still creates everything
            validate_capacity(good, addresses, ENV)


class ProfileCapacity(unittest.TestCase):
    def setUp(self):
        patcher = patch('profile_capacity.dns_records', return_value=None)  # these cases are for an environment without managed DNS
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_partial_capacity_cleanup_points_to_full_destroy(self):
        with self.assertRaisesRegex(ValueError, 'reviewed environment destroy'):
            capacity_stage('cleanup', {}, Mock(environment=ENV))

    def test_exact_owners_and_tags_before_apply(self):
        good = plan()
        addresses = [row['address'] for row in good['resource_changes']]
        self.assertEqual(len(validate_capacity(good, addresses, ENV)), 8)
        for change in ('remove', 'tag', 'public', 'delete', 'instance-type', 'root-size', 'disk-size'):
            bad = copy.deepcopy(good)
            if change == 'remove':
                bad['resource_changes'].pop()
            elif change == 'tag':
                bad['resource_changes'][0]['change']['after']['tags']['KitEnvironment'] = 'sandboxkit'
            elif change == 'public':
                bad['resource_changes'][0]['change']['after']['associate_public_ip_address'] = True
            elif change == 'instance-type':
                bad['resource_changes'][0]['change']['after']['instance_type'] = 'r7a.2xlarge'
            elif change == 'root-size':
                bad['resource_changes'][0]['change']['after']['root_block_device'][0]['volume_size'] = 64
            elif change == 'disk-size':
                bad['resource_changes'][2]['change']['after']['size'] = 8
            else:
                bad['resource_changes'][0]['change']['actions'] = ['delete']
            with self.assertRaises(ValueError):
                validate_capacity(bad, addresses, ENV)

    def test_permission_failure_stops_before_apply(self):
        saved = Mock()
        commands = Mock(environment=ENV)
        commands.invoke.side_effect = RuntimeError('DryRun denied')
        with patch('profile_capacity.CapacityPlan', return_value=saved), \
             patch('profile_capacity.read_bound', return_value=json.dumps({'foundation': {}}).encode()), \
             patch('reference_capacity.aws', return_value={'Reservations': []}), \
             patch('foundation_runner.verify_private_source'):
            with self.assertRaises(RuntimeError):
                capacity_stage('deploy', {'tfvars_path': 'inputs.json', 'tfvars_sha256': 'a'*64,
                                          'plan_json_path': 'plan.json'}, commands)
        saved.apply.assert_not_called()

    def test_lifecycle_rejects_drift_before_stopping_hosts(self):
        hosts = inventory()['hosts']
        instances = []
        disks = {}
        for host in hosts.values():
            volumes = [disk['volume_id'] for disk in host['data_disks'].values()]
            disks[host['id']] = volumes
            instances.append({'InstanceId': host['id'], 'PrivateIpAddress': host['private_ip'],
                'State': {'Name': 'running'}, 'Tags': [{'Key': key, 'Value': value} for key, value in {
                    'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': ENV + '-sandbox-kit',
                    'KitEnvironment': ENV}.items()],
                'BlockDeviceMappings': [{'Ebs': {'VolumeId': volume}} for volume in volumes]})
        stopped = copy.deepcopy(instances)
        for instance in stopped:
            instance['State']['Name'] = 'stopped'
        review = {'approved': True, 'authorization_id': 'test', 'action': 'pause',
                  'capacity_lifecycle_authorized': 'pause',
                  'capacity_apply_allowed': False, 'bound_files': [],
                  'inventory': {'path': 'inventory.json', 'sha256': 'a'*64},
                  'retained_volumes': disks}
        commands = Mock(environment=ENV)
        with patch('profile_capacity.read_bound', return_value=json.dumps(inventory()).encode()), \
             patch('reference_capacity.aws', side_effect=[{'Reservations': [{'Instances': instances}]},
                   {}, {'Reservations': [{'Instances': stopped}]}]) as aws:
            result = lifecycle('pause', review, commands)
            self.assertFalse(result['data_recovery_accepted'])
            self.assertEqual(result['cost_state'], 'EC2 compute stopped; EBS storage remains allocated')
            self.assertEqual(aws.call_count, 3)
        with patch('profile_capacity.read_bound', return_value=json.dumps(inventory()).encode()), \
             patch('reference_capacity.aws', return_value={'Reservations': [{'Instances': instances}]}) as aws:
            instances[0]['Tags'] = []
            with self.assertRaisesRegex(ValueError, 'ownership'):
                lifecycle('pause', review, commands)
            self.assertEqual(aws.call_count, 1)


if __name__ == '__main__':
    unittest.main()

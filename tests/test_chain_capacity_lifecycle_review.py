import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_capacity_lifecycle_review as lifecycle_review
import kit_environments as ke
from kit_machines import environment_vms


class LifecycleReviewTests(unittest.TestCase):
    def test_review_uses_chain_capacity_inventory_and_uploads_digest_bound_pause(self):
        environment = 'hackathon-small'
        groups = environment_vms('hackathon', 'small')
        hosts, instances = {}, []
        for index, (group_name, group) in enumerate(sorted(groups.items()), 1):
            instance_id = 'i-' + ('%017x' % index)
            disks, blocks = {}, [{'Ebs': {'VolumeId': 'vol-' + ('%017x' % (100 + index))}}]
            for disk_index, (disk_name, spec) in enumerate(sorted(group['data_disks'].items()), 1):
                volume_id = 'vol-' + ('%017x' % (index * 10 + disk_index))
                disks[disk_name] = {'volume_id': volume_id, 'size_gib': spec['size_gib'],
                                    'encrypted': True, 'retained': True}
                blocks.append({'Ebs': {'VolumeId': volume_id}})
            private_ip = '10.0.0.%d' % index
            hosts[environment + '-' + group_name + '-1'] = {
                'id': instance_id, 'roles': group['roles'], 'instance_type': group['instance_type'],
                'root_disk_gib': group['root_disk_gib'], 'public_ipv4': False,
                'private_ip': private_ip, 'data_disks': disks}
            instances.append({'InstanceId': instance_id, 'PrivateIpAddress': private_ip,
                              'Tags': [{'Key': 'created-by-sandbox-kit', 'Value': 'true'},
                                       {'Key': 'sandbox-kit-environment', 'Value': environment + '-sandbox-kit'},
                                       {'Key': 'KitEnvironment', 'Value': environment}],
                              'BlockDeviceMappings': blocks})
        inventory_raw = json.dumps({'vm_count': len(hosts), 'hosts': hosts}).encode()
        uploads = []
        config = ke.load()
        identifiers = ke.identifiers(environment, config)

        class Store:
            client = object()
            bucket = config['aws']['state_bucket']
            account_id = config['aws']['account_id']
            kms_key_arn = 'arn:aws:kms:%s:%s:key/test-key' % (config['aws']['region'], config['aws']['account_id'])
            storage_protection_verifier = staticmethod(lambda: True)

        class Chain:
            def __init__(self, *args, **kwargs):
                pass

            def read(self):
                return {'stages': {'capacity': [['planned', 'authorized', 'applying', 'applied']]}}, 'etag', None

        def upload(directory, bucket, env, digest):
            uploads.append((bucket, env, digest, json.loads((Path(directory) / 'stage.json').read_bytes())))

        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/' + config['github']['branch'],
                   'sha': 'a' * 40, 'actor': 'owner', 'triggering_actor': 'owner'}
        with patch('chain_gate.authorize', return_value={'attempt': 1}), \
             tempfile.TemporaryDirectory() as workdir:
            result = lifecycle_review.build(
                environment, 'chain-123456', 'pause', actions=actions, config=config, store=Store(),
                state_factory=Chain, inventory_reader=lambda: inventory_raw,
                describe=lambda ids: {'Reservations': [{'Instances': instances}]}, sources=[], uploader=upload,
                workdir=workdir)
        self.assertEqual(result['stage'], 'pause')
        self.assertEqual(result['attempt'], 1)
        self.assertEqual(uploads[0][1], environment)
        stage = uploads[0][3]['stages']['capacity']
        self.assertEqual(stage['action'], 'pause')
        self.assertFalse(stage['capacity_apply_allowed'])
        self.assertEqual(set(stage['retained_volumes']), {row['InstanceId'] for row in instances})


class ReferenceLifecycleReviewTests(unittest.TestCase):
    def test_the_reference_pause_review_covers_every_machine_and_is_refused_by_the_selection_template(self):
        import reference_capacity as rc
        import selection_template as st
        from kit_machines import environment as machines_environment
        environment, config = rc.REF['id'], ke.load()
        registered = machines_environment(environment, config)
        groups = environment_vms(registered['profile'], registered['size'])
        hosts, instances, number = {}, [], 0
        for group_name, group in sorted(groups.items()):
            for index in range(1, int(group.get('count', 1)) + 1):
                number += 1
                disks, blocks = {}, [{'Ebs': {'VolumeId': 'vol-%017x' % (1000 + number)}}]
                for disk_name, spec in sorted(group['data_disks'].items()):
                    volume = 'vol-%017x' % (number * 10 + len(disks) + 1)
                    disks[disk_name] = {'volume_id': volume, 'size_gib': spec['size_gib'], 'encrypted': True, 'retained': True}
                    blocks.append({'Ebs': {'VolumeId': volume}})
                address = '10.0.%d.%d' % (number // 200 + 1, number % 200 + 1)
                hosts['%s-%s-%d' % (environment, group_name, index)] = {
                    'id': 'i-%017x' % number, 'roles': group['roles'], 'instance_type': group['instance_type'],
                    'root_disk_gib': group['root_disk_gib'], 'public_ipv4': False, 'private_ip': address, 'data_disks': disks}
                instances.append({'InstanceId': 'i-%017x' % number, 'PrivateIpAddress': address,
                                  'Tags': [{'Key': 'created-by-sandbox-kit', 'Value': 'true'},
                                           {'Key': 'sandbox-kit-environment', 'Value': rc.REF['label']},
                                           {'Key': 'KitEnvironment', 'Value': environment}],
                                  'BlockDeviceMappings': blocks})
        uploads = []

        class Store:
            client, bucket, account_id = object(), config['aws']['state_bucket'], config['aws']['account_id']
            kms_key_arn = 'arn:aws:kms:%s:%s:key/k' % (config['aws']['region'], config['aws']['account_id'])
            storage_protection_verifier = staticmethod(lambda: True)

        class Chain:
            def __init__(self, *args, **kwargs):
                pass

            def read(self):
                return {'stages': {'capacity': [['planned', 'authorized', 'applying', 'applied']]}}, 'etag', None
        actions = {'repository': config['github']['repository'], 'ref': 'refs/heads/' + config['github']['branch'],
                   'sha': 'a' * 40, 'actor': 'o', 'triggering_actor': 'o'}
        inventory = json.dumps({'vm_count': len(hosts), 'hosts': hosts}).encode()
        with patch('chain_gate.authorize', return_value={'attempt': 1}), tempfile.TemporaryDirectory() as workdir:
            for action in ('pause', 'resume'):
                lifecycle_review.build(
                    environment, 'chain-123456', action, actions=actions, config=config, store=Store(), state_factory=Chain,
                    inventory_reader=lambda: inventory, describe=lambda ids: {'Reservations': [{'Instances': instances}]},
                    sources=[], workdir=workdir,
                    uploader=lambda directory, bucket, env, digest: uploads.append(json.loads((Path(directory) / 'stage.json').read_bytes())))
        self.assertEqual(len(hosts), 11)
        for review, action in zip(uploads, ('pause', 'resume')):
            stage = review['stages']['capacity']
            self.assertEqual((stage['action'], stage['approved'], stage['capacity_apply_allowed']), (action, False, False))
            self.assertEqual(set(stage['retained_volumes']), {row['InstanceId'] for row in instances})
        with self.assertRaises(ValueError):
            st.lifecycle_template(environment, 'pause', [], 'a' * 40, __import__('datetime').datetime.now(__import__('datetime').timezone.utc))
        selection = next(e for e, v in config['environments'].items() if v['profile'] == 'hackathon')
        with self.assertRaises(ValueError):
            st.reference_lifecycle_template(selection, 'pause', [], 'a' * 40, __import__('datetime').datetime.now(__import__('datetime').timezone.utc))


if __name__ == '__main__':
    unittest.main()

"""Exercise the real stage dispatcher and lifecycle guards with AWS calls stubbed."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'tests'))
from reference_stages import run_stages
from test_profile_cluster import inventory

ENV = 'hackathon-small'


def reviewed(action):
    inv = inventory()
    volumes = {}
    instances = []
    for host in inv['hosts'].values():
        disks = [row['volume_id'] for row in host['data_disks'].values()]
        volumes[host['id']] = disks
        instances.append({'InstanceId': host['id'], 'PrivateIpAddress': host['private_ip'],
            'State': {'Name': 'running' if action == 'pause' else 'stopped'},
            'Tags': [{'Key': k, 'Value': v} for k, v in {
                'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': ENV + '-sandbox-kit',
                'KitEnvironment': ENV}.items()],
            'BlockDeviceMappings': [{'Ebs': {'VolumeId': disk}} for disk in disks]})
    return inv, volumes, instances


class LifecycleDispatcherTests(unittest.TestCase):
    def test_real_dispatcher_runs_pause_and_resume_with_action_bound_authorization(self):
        for action in ('pause', 'resume'):
            with self.subTest(action=action):
                inv, volumes, before = reviewed(action)
                after = copy.deepcopy(before)
                expected = 'stopped' if action == 'pause' else 'running'
                for instance in after:
                    instance['State']['Name'] = expected
                review = {'approved': True, 'authorization_id': 'chain-123456', 'action': action,
                    'capacity_lifecycle_authorized': action, 'capacity_apply_allowed': False,
                    'bound_files': [], 'inventory': {'path': 'inventory.json', 'sha256': 'a' * 64},
                    'retained_volumes': volumes}
                commands = Mock(environment=ENV)
                aws_results = [{'Reservations': [{'Instances': before}]}]
                aws_results.extend([{}] * (1 if action == 'pause' else 2))
                aws_results.append({'Reservations': [{'Instances': after}]})
                with patch('profile_capacity.read_bound', return_value=json.dumps(inv).encode()), \
                     patch('reference_capacity.aws', side_effect=aws_results) as aws:
                    result = run_stages(action, {'capacity': review}, commands)
                self.assertEqual(result['action'], action)
                self.assertFalse(result['runtime_accepted'])
                self.assertEqual(aws.call_count, len(aws_results))
                operations = [call.args for call in aws.call_args_list]
                self.assertTrue(any(('stop-instances' if action == 'pause' else 'start-instances') in call
                                    for call in operations))

    def test_apply_workflow_routes_lifecycle_to_matching_real_dispatcher_action(self):
        workflow = (KIT / '.github/workflows/sandbox-kit-chain-capacity-apply.yml').read_text()
        self.assertIn('pause|resume) LAYERS=machines; STAGE_ACTION="$MODE" ;;', workflow)
        self.assertIn('teardown) LAYERS="machines platform mosip"; STAGE_ACTION=destroy ;;', workflow)
        self.assertIn('*) LAYERS=machines; STAGE_ACTION=deploy ;;', workflow)

    def test_capacity_apply_permission_cannot_authorize_lifecycle_and_lifecycle_cannot_apply_capacity(self):
        inv, volumes, instances = reviewed('pause')
        commands = Mock(environment=ENV)
        for review in (
            {'approved': True, 'authorization_id': 'chain-123456', 'action': 'pause',
             'capacity_lifecycle_authorized': None, 'capacity_apply_allowed': False,
             'bound_files': [], 'inventory': {'path': 'inventory.json', 'sha256': 'a' * 64},
             'retained_volumes': volumes},
            {'approved': True, 'authorization_id': 'chain-123456', 'action': 'pause',
             'capacity_lifecycle_authorized': 'pause', 'capacity_apply_allowed': True,
             'bound_files': [], 'inventory': {'path': 'inventory.json', 'sha256': 'a' * 64},
             'retained_volumes': volumes},
        ):
            with patch('profile_capacity.read_bound', return_value=json.dumps(inv).encode()), \
                 patch('reference_capacity.aws', return_value={'Reservations': [{'Instances': instances}]}) as aws:
                with self.assertRaises(ValueError):
                    run_stages('pause', {'capacity': review}, commands)
                self.assertEqual(aws.call_count, 0)


if __name__ == '__main__':
    unittest.main()

"""Profile-independent live permission checks, using only mocked AWS calls."""
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from aws_capacity_preflight import check, creation_requests, read_selection_capacity


class PermissionPreflightTests(unittest.TestCase):
    def test_selection_quota_and_az_offerings_are_read_before_deploy(self):
        plan = {'variables': {'foundation': {'value': {'availability_zone': 'ap-south-1a'}}},
                'resource_changes': [dict(mode='managed', type='aws_instance',
                    change={'actions': ['create'], 'after': {'instance_type': kind}})
                    for kind in ('r6a.2xlarge', 't3a.large')]}
        calls = []
        live = {'running': [{'InstanceType': 't3a.medium'}], 'reserved': []}
        def run(argv, **kwargs):
            calls.append(argv)
            if 'describe-instance-type-offerings' in argv:
                payload = {'InstanceTypeOfferings': [
                    {'Location': 'ap-south-1a', 'InstanceType': kind} for kind in ('r6a.2xlarge', 't3a.large')]}
            elif 'describe-instances' in argv:
                payload = {'Reservations': [{'Instances': live['running']}]}
            elif 'describe-capacity-reservations' in argv:
                payload = {'CapacityReservations': live['reserved']}
            else:
                payload = {'Quota': {'Value': 96}}
            return SimpleNamespace(returncode=0, stdout=json.dumps(payload).encode())
        result = read_selection_capacity(plan, 'fixture-profile', 'ap-south-1', run)
        self.assertEqual(result['quota_vcpu'], 96)
        self.assertEqual(result['declared_total_vcpu'], 94)
        self.assertEqual((result['running_vcpu'], result['reserved_unused_vcpu'], result['new_vcpu']), (2, 0, 10))
        self.assertEqual(result['resources_created'], 0)
        self.assertEqual(len(calls), 4)
        self.assertTrue(all('--region' in call for call in calls))
        running_call, = [call for call in calls if 'describe-instances' in call]
        self.assertIn('Name=instance-state-name,Values=pending,running', running_call)
        def low_quota(argv, **kwargs):
            response = run(argv, **kwargs)
            if 'get-service-quota' in argv:
                response.stdout = b'{"Quota":{"Value":11}}'
            return response
        with self.assertRaisesRegex(ValueError, 'cannot fit'):
            read_selection_capacity(plan, 'fixture-profile', 'ap-south-1', low_quota)
        # Running instances elsewhere push the total over a quota that the declared-total check would pass.
        live['running'] = [{'InstanceType': 'r6a.2xlarge'}] * 11
        with self.assertRaisesRegex(ValueError, 'cannot fit'):
            read_selection_capacity(plan, 'fixture-profile', 'ap-south-1', run)
        live['running'] = []
        live['reserved'] = [{'InstanceType': 'r6a.2xlarge', 'AvailableInstanceCount': 12}]
        with self.assertRaisesRegex(ValueError, 'cannot fit'):
            read_selection_capacity(plan, 'fixture-profile', 'ap-south-1', run)

    def plan(self, profile, environment):
        tags = {'KitEnvironment': environment, 'KitProfile': profile, 'created-by-sandbox-kit': 'true'}
        values = {
            'aws_key_pair': {'key_name': environment+'-key', 'public_key': 'ssh-ed25519 AAAA test'},
            'aws_security_group': {'name': environment+'-group', 'description': 'private workload', 'vpc_id': 'vpc-123'},
            'aws_ebs_volume': {'availability_zone': 'ap-south-1a', 'size': 100, 'type': 'gp3', 'encrypted': True},
        }
        return {'resource_changes': [dict(mode='managed', type=kind, address=kind+'.workload',
                change={'actions':['create'], 'after':dict(value, tags_all=tags)}) for kind,value in values.items()]}

    def test_both_profiles_use_the_actual_plan_tags_and_non_mutating_requests(self):
        for profile, environment in [('rdi-reference','sandboxkit'),('hackathon','hackathon-small')]:
            calls=[]
            def run(argv, **kwargs):
                calls.append(argv)
                payload=json.loads(argv[-1]);self.assertIs(payload['DryRun'], True)
                tags={t['Key']:t['Value'] for t in payload['TagSpecifications'][0]['Tags']}
                self.assertEqual(tags['KitEnvironment'], environment)
                self.assertEqual(tags['KitProfile'], profile)
                return SimpleNamespace(returncode=254, stderr=b'An error occurred (DryRunOperation)')
            result=check(self.plan(profile,environment),'selected-profile','ap-south-1',run)
            self.assertEqual(len(calls),3);self.assertEqual(result['resources_created'],0)
            self.assertFalse(result['run_instances_verified'])

    def test_readonly_role_or_invalid_input_stops_before_next_request(self):
        for error in [b'(UnauthorizedOperation)',b'(InvalidParameterValue)',b'connect timeout']:
            calls=[]
            def run(argv, **kwargs):
                calls.append(argv);return SimpleNamespace(returncode=254,stderr=error)
            with self.assertRaises(RuntimeError):check(self.plan('hackathon','hackathon-small'),'profile','ap-south-1',run)
            self.assertEqual(len(calls),1)

    def test_zero_exit_is_not_authorization_proof(self):
        with self.assertRaises(RuntimeError):
            check(self.plan('rdi-reference','sandboxkit'),'profile','ap-south-1',
                  lambda *a,**k:SimpleNamespace(returncode=0,stderr=b''))

    def test_noops_are_skipped_and_missing_tags_fail_closed(self):
        plan=self.plan('hackathon','hackathon-small')
        for row in plan['resource_changes']:row['change']['actions']=['no-op']
        self.assertEqual(creation_requests(plan),[])
        plan['resource_changes'][0]['change']['actions']=['create']
        plan['resource_changes'][0]['change']['after']['tags_all']={}
        with self.assertRaises(ValueError):creation_requests(plan)

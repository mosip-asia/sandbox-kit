"""The public-entry handoff cannot select arbitrary or private subnets."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import kit_environments as ke
import runner_capacity_inputs as capacity
import runner_machine_tfvars as machines
import reference_capacity


class FakeEC2:
    def __init__(self, config, handoff):
        self.calls = []
        self.subnets = [{'SubnetId': value, 'VpcId': handoff['vpc_id'], 'State': 'available',
                         'AvailabilityZone': config['network']['availability_zones'][int(key)],
                         'CidrBlock': config['network']['public_subnet_cidrs'][int(key)]}
                        for key, value in handoff['public_subnet_ids'].items()]
        self.tables = [{'VpcId': handoff['vpc_id'], 'Associations': [
            {'SubnetId': subnet['SubnetId'], 'AssociationState': {'State': 'associated'}} for subnet in self.subnets],
            'Routes': [{'DestinationCidrBlock': '0.0.0.0/0', 'State': 'active', 'GatewayId': 'igw-' + '1' * 17}]}]
        self.gateways = [{'InternetGatewayId': 'igw-' + '1' * 17,
                          'Attachments': [{'VpcId': handoff['vpc_id'], 'State': 'available'}]}]

    def describe_subnets(self, **kwargs):
        self.calls.append(('describe_subnets', kwargs))
        return {'Subnets': self.subnets}

    def describe_route_tables(self, **kwargs):
        self.calls.append(('describe_route_tables', kwargs))
        return {'RouteTables': self.tables}

    def describe_internet_gateways(self, **kwargs):
        self.calls.append(('describe_internet_gateways', kwargs))
        return {'InternetGateways': self.gateways}


class PublicNetwork(unittest.TestCase):
    def setUp(self):
        self.config = ke.load()
        self.handoff = {'vpc_id': 'vpc-' + '1' * 17,
                        'public_subnet_ids': {'0': 'subnet-' + '1' * 17, '1': 'subnet-' + '2' * 17},
                        'private_subnet_ids': {'0': 'subnet-' + '3' * 17, '1': 'subnet-' + '4' * 17}}
        self.ec2 = FakeEC2(self.config, self.handoff)

    def test_complete_shared_handoff_and_live_public_routes_are_read_only(self):
        expected = list(self.handoff['public_subnet_ids'].values())
        self.assertEqual(machines.public_subnet_ids(self.config, self.handoff), expected)
        self.assertEqual(capacity.verify_public_network(self.config, self.handoff, self.ec2), expected)
        self.assertEqual([name for name, _ in self.ec2.calls],
                         ['describe_subnets', 'describe_route_tables', 'describe_internet_gateways'])

    def test_invalid_handoff_is_refused(self):
        for case in ('missing', 'duplicate', 'private', 'malformed'):
            value = copy.deepcopy(self.handoff)
            if case == 'missing':
                del value['public_subnet_ids']['1']
            elif case == 'duplicate':
                value['public_subnet_ids']['1'] = value['public_subnet_ids']['0']
            elif case == 'private':
                value['public_subnet_ids']['1'] = value['private_subnet_ids']['1']
            else:
                value['public_subnet_ids']['1'] = 'subnet-unsafe'
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, 'public subnet handoff'):
                machines.public_subnet_ids(self.config, value)

    def test_live_subnet_and_route_mismatches_are_refused(self):
        for case in ('vpc', 'zone', 'cidr', 'state', 'missing_association', 'nat', 'blackhole', 'detached_gateway'):
            ec2 = FakeEC2(self.config, self.handoff)
            if case == 'vpc':
                ec2.subnets[0]['VpcId'] = 'vpc-' + '2' * 17
            elif case == 'zone':
                ec2.subnets[0]['AvailabilityZone'] = 'ap-south-1z'
            elif case == 'cidr':
                ec2.subnets[0]['CidrBlock'] = '10.99.0.0/24'
            elif case == 'state':
                ec2.subnets[0]['State'] = 'pending'
            elif case == 'missing_association':
                ec2.tables[0]['Associations'].pop()
            elif case == 'nat':
                ec2.tables[0]['Routes'][0]['GatewayId'] = 'nat-' + '1' * 17
            elif case == 'blackhole':
                ec2.tables[0]['Routes'][0]['State'] = 'blackhole'
            else:
                ec2.gateways[0]['Attachments'][0]['State'] = 'detached'
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, 'differ from the shared base'):
                capacity.verify_public_network(self.config, self.handoff, ec2)

    def test_route_table_pagination_is_read_and_repeated_tokens_are_rejected(self):
        ec2 = self.ec2
        original = ec2.tables[0]
        def pages(**kwargs):
            if 'NextToken' not in kwargs:
                return {'RouteTables': [dict(original, Associations=original['Associations'][:1])], 'NextToken': 'next'}
            return {'RouteTables': [dict(original, Associations=original['Associations'][1:])]}
        ec2.describe_route_tables = pages
        self.assertEqual(len(capacity.verify_public_network(self.config, self.handoff, ec2)), 2)
        ec2.describe_route_tables = lambda **kwargs: {'RouteTables': [], 'NextToken': 'same'}
        with self.assertRaisesRegex(ValueError, 'differ from the shared base'):
            capacity.verify_public_network(self.config, self.handoff, ec2)

    def test_existing_capacity_guard_cannot_accidentally_apply_or_destroy_public_resources(self):
        address = 'module.public_entry.aws_lb.entry[0]'
        plan = {'resource_changes': [{'mode': 'managed', 'address': address, 'type': 'aws_lb',
                                      'change': {'actions': ['create'], 'after': {}}}]}
        # An ordinary capacity plan may never carry entry resources; a teardown may only delete them (see test_public_entry_destroy).
        for disposal, message in ((False, 'dedicated lifecycle review'), (True, 'only delete public-entry owners')):
            with self.subTest(disposal=disposal), self.assertRaisesRegex(ValueError, message):
                reference_capacity.validate_capacity(plan, [address], disposal=disposal)

    def test_smoke_cleanup_matches_partial_inventory_with_listener_and_aliases(self):
        inventory = {'load_balancer': {}, 'target_group': {}, 'entry_group': {}}
        planned = {'aws_lb.entry[0]', 'aws_lb_listener.https[0]', 'aws_lb_target_group.entry[0]',
                   'aws_security_group.entry[0]', 'aws_vpc_security_group_ingress_rule.entry_https[0]',
                   'aws_route53_record.public["register.example.invalid"]'}
        self.assertTrue(reference_capacity._smoke_cleanup_inventory_matches(inventory, planned))
        self.assertTrue(reference_capacity._smoke_cleanup_inventory_matches(
            {'load_balancer': {}, 'target_group': None, 'entry_group': {}},
            {'aws_lb.entry[0]', 'aws_security_group.entry[0]', 'aws_lb_listener.https[0]'}))
        self.assertFalse(reference_capacity._smoke_cleanup_inventory_matches(
            {'load_balancer': {}, 'target_group': None, 'entry_group': {}},
            {'aws_lb.entry[0]', 'aws_lb_target_group.entry[0]', 'aws_security_group.entry[0]'}))

    def test_capacity_review_binds_the_new_terraform_module(self):
        files = list(KIT.glob('terraform/**/*.tf')) + list((KIT / 'scripts/operations').glob('*.py'))
        files += [KIT / 'upstream-lock.json', KIT / 'terraform/layers/machines/.terraform.lock.hcl',
                  KIT / 'sandbox-kit.config.json', KIT / 'scripts/implementation/kit_environments.py',
                  KIT / '.github/workflows/sandbox-kit-reference-stages.yml']
        rows = [{'path': str(path), 'sha256': '0' * 64, 'private': False} for path in files]
        review = {'approved': True, 'authorization_id': 'fixture', 'capacity_apply_allowed': True,
                  'capacity_lifecycle_authorized': None, 'bound_files': rows}
        plan = reference_capacity.CapacityPlan(Mock(), KIT / 'terraform/layers/machines', review)
        target = str(KIT / 'terraform/modules/public-entry/main.tf')
        review['bound_files'] = [row for row in rows if row['path'] != target]
        with self.assertRaisesRegex(ValueError, 'Complete capacity source binding required'):
            plan.verify()
        review['bound_files'] = rows
        with patch.object(reference_capacity, 'read_bound', side_effect=RuntimeError('binding checked')):
            with self.assertRaisesRegex(RuntimeError, 'binding checked'):
                plan.verify()


if __name__ == '__main__':
    unittest.main()

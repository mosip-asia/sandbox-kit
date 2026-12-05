"""The provider's whole-set-unknown prepare must remain tied to reviewed state."""
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import reference_capacity as capacity


class OpaqueInputs(unittest.TestCase):
    def test_plan_variables_must_match_reviewed_inputs(self):
        self.assertTrue(capacity.verify_opaque_attach_inputs({'variables': {'x': {'value': 1}}}, {'x': 1}))
        for plan in ({'variables': {'x': {'value': 2}}}, {'variables': {}}, {}):
            with self.subTest(plan=plan), self.assertRaisesRegex(ValueError, 'variables'):
                capacity.verify_opaque_attach_inputs(plan, {'x': 1})


class LiveMembership(unittest.TestCase):
    scope = {'environment': 'example-rdi', 'support_id': 'i-0123456789abcdef0', 'support_ip': '10.0.3.10',
             'vpc_id': 'vpc-0123456789abcdef0', 'shared_base': 'example-base',
             'support_security_group_ids': ['sg-0aaaaaaaaaaaaaaaa']}
    baseline = 'sg-0aaaaaaaaaaaaaaaa'
    target = 'sg-0bbbbbbbbbbbbbbbb'
    eni = 'eni-0123456789abcdef0'

    def responses(self, instance_groups, eni_groups):
        groups = lambda values: [{'GroupId': value} for value in values]
        instance = {'InstanceId': self.scope['support_id'], 'PrivateIpAddress': self.scope['support_ip'],
                    'VpcId': self.scope['vpc_id'], 'State': {'Name': 'running'},
                    'SecurityGroups': groups(instance_groups), 'NetworkInterfaces': [
                        {'NetworkInterfaceId': self.eni, 'Attachment': {'DeviceIndex': 0}}]}
        interface = {'NetworkInterfaceId': self.eni, 'VpcId': self.scope['vpc_id'],
                     'Attachment': {'InstanceId': self.scope['support_id'], 'DeviceIndex': 0}, 'Groups': groups(eni_groups)}
        return [{'Reservations': [{'Instances': [instance]}]}, {'NetworkInterfaces': [interface]}]

    def test_instance_and_primary_eni_must_match_exactly(self):
        for instance_groups, eni_groups, valid in (([self.baseline], [self.baseline], True),
                                                   ([self.baseline, self.target], [self.baseline], False),
                                                   ([self.baseline], [self.baseline, self.target], False)):
            with self.subTest(valid=valid), patch.object(capacity, 'aws', side_effect=self.responses(instance_groups, eni_groups)), \
                    patch.object(capacity, 'next_read_phase', return_value='read'):
                if valid:
                    capacity.verify_support_group_membership(object(), self.scope, [self.baseline])
                else:
                    with self.assertRaises(ValueError):
                        capacity.verify_support_group_membership(object(), self.scope, [self.baseline])

    def test_postcheck_retries_stale_reads_but_never_accepts_persistent_mismatch(self):
        tags = {'KitEnvironment': 'example-rdi', 'KitSharedBase': 'example-base', 'KitProfile': 'rdi-reference',
                'ManagedBy': 'mosip-sandbox-kit', 'created-by-sandbox-kit': 'true',
                'sandbox-kit-environment': 'example-rdi-sandbox-kit'}
        target = {'GroupId': self.target, 'VpcId': self.scope['vpc_id'],
                  'Tags': [{'Key': key, 'Value': value} for key, value in tags.items()]}
        plan = SimpleNamespace(root=KIT / 'terraform/layers/machines')
        commands = SimpleNamespace(invoke=Mock(return_value=('id = "' + self.target + '"\n').encode()))
        with patch.object(capacity, '_smoke_security_group', return_value=target), \
                patch.object(capacity, 'verify_support_group_membership', side_effect=[ValueError('stale'), None]) as verify:
            capacity.verify_prepared_support_groups(plan, commands, self.scope, attempts=2, sleep=lambda _: None)
            self.assertEqual(verify.call_count, 2)
        with patch.object(capacity, '_smoke_security_group', return_value=target), \
                patch.object(capacity, 'verify_support_group_membership', side_effect=ValueError('mismatch')):
            with self.assertRaisesRegex(ValueError, 'mismatch'):
                capacity.verify_prepared_support_groups(plan, commands, self.scope, attempts=2, sleep=lambda _: None)


if __name__ == '__main__':
    unittest.main()

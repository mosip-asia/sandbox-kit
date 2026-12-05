"""Read-only discovery must not declare a public entry gone on missing evidence."""
import hashlib
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import aws_inventory
import kit_environments as ke
import public_entry_inventory
from test_aws_inventory import fake as base_fake


class PublicEntryInventory(unittest.TestCase):
    def setUp(self):
        self.config = ke.load()
        self.environment = ke.reference(self.config)['id']
        self.domain = ke.environment(self.environment, self.config)['domain']
        self.name = 'sbk-public-' + hashlib.sha256(self.environment.encode()).hexdigest()[:12]
        self.tags = [{'Key': k, 'Value': v} for k, v in {
            'KitEnvironment': self.environment, 'ManagedBy': 'mosip-sandbox-kit',
            'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': self.environment + '-sandbox-kit'}.items()]

    def aws(self, *, resources=False, bad_tags=False, deny=None):
        calls = []
        lb = 'arn:aws:elasticloadbalancing:region:111122223333:loadbalancer/net/public/1234567890abcdef'
        tg = 'arn:aws:elasticloadbalancing:region:111122223333:targetgroup/public/1234567890abcdef'
        def call(*args):
            calls.append(args)
            service, action = args[:2]
            if action == deny:
                raise RuntimeError('sensitive provider error')
            if action == 'describe-load-balancers':
                return {'LoadBalancers': [{'LoadBalancerName': self.name, 'LoadBalancerArn': lb}] if resources else []}
            if action == 'describe-target-groups':
                return {'TargetGroups': [{'TargetGroupName': self.name, 'TargetGroupArn': tg}] if resources else []}
            if action == 'describe-tags':
                return {'TagDescriptions': [{'ResourceArn': args[-1], 'Tags': [] if bad_tags else self.tags}]}
            if action == 'list-hosted-zones':
                return {'HostedZones': [{'Id': '/hostedzone/Z1234567890ABC', 'Name': 'iam.' + self.domain + '.',
                                         'Config': {'PrivateZone': True}}] if resources else []}
            if action == 'list-tags-for-resource':
                return {'ResourceTagSet': {'ResourceId': args[-1], 'ResourceType': 'hostedzone', 'Tags': [] if bad_tags else self.tags}}
            if action == 'list-resource-record-sets':
                return {'ResourceRecordSets': [{'Name': 'register.' + self.domain + '.', 'Type': 'A'}] if resources else []}
            return base_fake()(*args)
        return call, calls

    def test_no_candidates_and_no_mutations(self):
        aws, calls = self.aws()
        found, errors = public_entry_inventory.inspect(self.environment, self.config, aws)
        self.assertFalse(errors)
        self.assertTrue(all(value == [] for value in found.values()))
        self.assertTrue(all(action.startswith(('describe-', 'list-')) for _, action, *_ in calls))

    def test_finds_owned_candidates_and_exact_public_dns(self):
        aws, _ = self.aws(resources=True)
        found, errors = public_entry_inventory.inspect(self.environment, self.config, aws)
        self.assertFalse(errors)
        self.assertEqual([len(found[key]) for key in found], [1, 1, 1, 1])
        self.assertEqual(found['public_entry_dns_candidates'], ['register.' + self.domain + ' A'])
        result = aws_inventory.inventory(self.environment, self.config, aws, include_public_entry=True)
        self.assertFalse(result['complete'])
        self.assertEqual(result['owned_count'], 4)

    def test_finds_legacy_environment_wide_private_zone(self):
        fallback, _ = self.aws()
        def aws(*args):
            if args[:2] == ('route53', 'list-hosted-zones'):
                return {'HostedZones': [{'Id': '/hostedzone/Z1234567890ABC',
                                         'Name': self.domain + '.',
                                         'Config': {'PrivateZone': True}}]}
            return fallback(*args)
        found, errors = public_entry_inventory.inspect(self.environment, self.config, aws)
        self.assertFalse(errors)
        self.assertEqual(found['public_entry_private_zones'], ['Z1234567890ABC:' + self.domain])

    def test_denied_or_foreign_reads_never_report_clean_and_hide_error_text(self):
        for kwargs in ({'resources': True, 'bad_tags': True}, {'deny': 'describe-load-balancers'}):
            with self.subTest(kwargs=kwargs):
                aws, _ = self.aws(**kwargs)
                found, errors = public_entry_inventory.inspect(self.environment, self.config, aws)
                self.assertTrue(errors)
                self.assertIsNone(found['public_entry_load_balancers'])
                self.assertNotIn('sensitive provider error', str(errors))
                result = aws_inventory.inventory(self.environment, self.config, aws, include_public_entry=True)
                self.assertFalse(result['complete'])
                self.assertFalse(result['listing_complete'])


if __name__ == '__main__':
    unittest.main()

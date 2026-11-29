"""Tests for the independent environment inventory."""
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import aws_inventory
import kit_environments as ke

CONFIG = ke.load()
ENV = next(iter(CONFIG['environments']))
DOMAIN = ENV + '.' + CONFIG['dns']['dns_suffix']


def fake(**found):
    def aws(*args):
        key = args[1]
        if key in found:
            return found[key]
        return {'describe-instances': {'Reservations': []}, 'describe-volumes': {'Volumes': []},
                'describe-security-groups': {'SecurityGroups': []}, 'describe-key-pairs': {'KeyPairs': []},
                'describe-addresses': {'Addresses': []}, 'describe-nat-gateways': {'NatGateways': []},
                'list-resource-record-sets': {'ResourceRecordSets': []}}[key]
    return aws


class InventoryTests(unittest.TestCase):
    def test_the_result_says_when_it_was_taken_what_it_is_bound_to_and_whether_every_read_worked(self):
        result = aws_inventory.inventory(ENV, CONFIG, fake(), binding={'chain_id': 'chain-123456', 'run_id': '99'})
        self.assertEqual(result['binding'], {'chain_id': 'chain-123456', 'run_id': '99'})
        self.assertTrue(result['listing_complete'])
        self.assertRegex(result['observed_at'], r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')
        self.assertEqual(aws_inventory.inventory(ENV, CONFIG, fake())['binding'], {})

    def test_a_failed_read_is_a_listing_that_is_not_complete_even_when_nothing_was_found(self):
        def broken(*args):
            if args[1] == 'describe-volumes':
                raise RuntimeError('AccessDenied')
            return fake()(*args)
        result = aws_inventory.inventory(ENV, CONFIG, broken)
        self.assertFalse(result['listing_complete'])
        self.assertFalse(result['complete'])
        self.assertTrue(result['errors'])

    def test_survivors_leave_complete_false_but_the_listing_complete(self):
        result = aws_inventory.inventory(ENV, CONFIG, fake(**{'describe-volumes': {'Volumes': [{'VolumeId': 'vol-1'}]}}))
        self.assertEqual((result['complete'], result['listing_complete'], result['owned_count']), (False, True, 1))

    def test_an_empty_environment_is_complete(self):
        result = aws_inventory.inventory(ENV, CONFIG, fake())
        self.assertTrue(result['complete'])
        self.assertEqual(result['owned_count'], 0)

    def test_each_kind_of_survivor_is_counted_and_fails_completeness(self):
        cases = {
            'describe-instances': {'Reservations': [{'Instances': [{'InstanceId': 'i-1', 'State': {'Name': 'running'}}]}]},
            'describe-volumes': {'Volumes': [{'VolumeId': 'vol-1'}]},
            'describe-security-groups': {'SecurityGroups': [{'GroupId': 'sg-1'}]},
            'describe-key-pairs': {'KeyPairs': [{'KeyName': ke.foundation_key_name(ENV)}]},
            'describe-addresses': {'Addresses': [{'AllocationId': 'eipalloc-1'}]},
            'describe-nat-gateways': {'NatGateways': [{'NatGatewayId': 'nat-1'}]},
            'list-resource-record-sets': {'ResourceRecordSets': [{'Name': DOMAIN + '.', 'Type': 'A'}]},
        }
        for key, response in cases.items():
            with self.subTest(key=key):
                result = aws_inventory.inventory(ENV, CONFIG, fake(**{key: response}))
                self.assertEqual(result['owned_count'], 1)
                self.assertFalse(result['complete'])

    def test_terminated_instances_other_keys_and_other_records_do_not_count(self):
        result = aws_inventory.inventory(ENV, CONFIG, fake(**{
            'describe-instances': {'Reservations': [{'Instances': [{'InstanceId': 'i-1', 'State': {'Name': 'terminated'}}]}]},
            'describe-key-pairs': {'KeyPairs': [{'KeyName': 'someone-else-key'}, {'KeyName': ke.foundation_key_name('another-environment')}]},
            'list-resource-record-sets': {'ResourceRecordSets': [{'Name': 'other.' + DOMAIN + '.', 'Type': 'A'}]}}))
        self.assertTrue(result['complete'])

    def test_two_environments_sharing_a_leading_word_do_not_claim_each_others_key_pair(self):
        # The key pair is `sandboxkit-<environment>-foundation`: a prefix test on the id made `sandboxkit` own the
        # `sandboxkit-hackathon-small-foundation` pair too (the earlier mis-attribution).
        one, other = 'sandboxkit', 'hackathon-small'
        self.assertEqual(ke.foundation_key_name(one), 'sandboxkit-sandboxkit-foundation')
        self.assertEqual(ke.foundation_key_name(other), 'sandboxkit-hackathon-small-foundation')
        pairs = {'KeyPairs': [{'KeyName': 'sandboxkit-sandboxkit-foundation'}, {'KeyName': 'sandboxkit-hackathon-small-foundation'}]}
        for environment, expected in ((one, ['sandboxkit-sandboxkit-foundation']), (other, ['sandboxkit-hackathon-small-foundation'])):
            with self.subTest(environment=environment):
                result = aws_inventory.inventory(environment, CONFIG, fake(**{'describe-key-pairs': pairs}))
                self.assertEqual(result['owned']['key_pairs'], expected)
        tagged = {'KeyPairs': [{'KeyName': 'renamed', 'Tags': [{'Key': 'KitEnvironment', 'Value': one}]}]}
        self.assertEqual(aws_inventory.inventory(one, CONFIG, fake(**{'describe-key-pairs': tagged}))['owned']['key_pairs'], ['renamed'])
        self.assertEqual(aws_inventory.inventory(other, CONFIG, fake(**{'describe-key-pairs': tagged}))['owned']['key_pairs'], [])

    def test_a_failed_read_is_never_reported_as_clean(self):
        def aws(*args):
            if args[1] == 'describe-volumes':
                raise RuntimeError('denied')
            return fake()(*args)
        result = aws_inventory.inventory(ENV, CONFIG, aws)
        self.assertFalse(result['complete'])
        self.assertTrue(result['errors'])

    def test_the_shared_base_is_reported_but_never_counted(self):
        shared = {'Reservations': [{'Instances': [{'InstanceId': 'i-vpn', 'State': {'Name': 'running'}}]}]}
        calls = []
        def aws(*args):
            calls.append(args)
            if 'Name=tag:KitRole,Values=wireguard' in args:
                return shared
            return fake()(*args)
        result = aws_inventory.inventory(ENV, CONFIG, aws)
        self.assertEqual(result['shared_base_instances'], ['i-vpn:running'])
        self.assertTrue(result['complete'])


if __name__ == '__main__':
    unittest.main()


class DnsRecordTests(unittest.TestCase):
    """The machines layer manages four records for the reference environment; the inventory used to look for two."""
    def names(self, *names, environment=ENV):
        records = [{'Name': name, 'Type': 'A'} for name in names]
        result = aws_inventory.inventory(environment, CONFIG, fake(**{'list-resource-record-sets': {'ResourceRecordSets': records}}))
        return result['owned']['dns_records'], result['owned_count']

    def domain(self, environment):
        return environment + '.' + CONFIG['dns']['dns_suffix']

    def test_every_record_the_machines_layer_manages_is_a_survivor_for_the_reference_profile(self):
        reference = next(e for e, row in CONFIG['environments'].items() if row['profile'] == 'rdi-reference')
        domain = self.domain(reference)
        found, count = self.names(domain + '.', '\\052.' + domain + '.', '*.' + domain + '.', 'iam-observ.' + domain + '.', 'rancher.' + domain + '.', environment=reference)
        self.assertEqual(count, 5)                      # the wildcard in both spellings, plus the apex and the two reference records
        self.assertTrue(any(row.startswith('rancher.') for row in found) and any(row.startswith('iam-observ.') for row in found))

    def test_a_selection_profile_manages_only_the_apex_and_the_wildcard(self):
        selection = next(e for e, row in CONFIG['environments'].items() if row['profile'] != 'rdi-reference')
        domain = self.domain(selection)
        found, count = self.names(domain + '.', '\\052.' + domain + '.', 'rancher.' + domain + '.', 'other.' + domain + '.', environment=selection)
        self.assertEqual(count, 2)

    def test_another_environments_or_a_lookalike_name_is_not_counted(self):
        reference = next(e for e, row in CONFIG['environments'].items() if row['profile'] == 'rdi-reference')
        domain = self.domain(reference)
        found, count = self.names('rancher.' + reference + '-2.' + CONFIG['dns']['dns_suffix'] + '.', 'x' + domain + '.', 'rancher.' + CONFIG['dns']['dns_suffix'] + '.', environment=reference)
        self.assertEqual((found, count), ([], 0))

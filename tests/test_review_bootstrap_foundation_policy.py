"""The bootstrap review keeps foundation policies inside their EC2 scope and still refuses anything broader."""
import copy
import json
import sys
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import load
from review_bootstrap import foundation_policy_problems, gains_only_acme_statements, gains_only_dns_statements, gains_only_quota_statement

REGION = load()['aws']['region']
ENV = 'selection-env'
ACCOUNT = '111111111111'
PERMISSIONS = {'vpc_id': 'vpc-0123456789abcdef0', 'private_subnet_id': 'subnet-0123456789abcdef0', 'allow_mutations': True}
ARN = 'arn:aws:ec2:' + REGION + ':111111111111:'
PIN = {'aws:RequestedRegion': REGION}
POLICY = {'Version': '2012-10-17', 'Statement': [
    {'Sid': 'ReadRegionalInventory', 'Effect': 'Allow', 'Action': ['ec2:Describe*', 'ec2:GetConsoleOutput'], 'Resource': '*', 'Condition': {'StringEquals': PIN}},
    {'Sid': 'ReadQuota', 'Effect': 'Allow', 'Action': 'servicequotas:GetServiceQuota', 'Resource': 'arn:aws:servicequotas:' + REGION + ':' + ACCOUNT + ':ec2/L-1216C47A', 'Condition': {'StringEquals': PIN}},
    {'Sid': 'LaunchApprovedDependencies', 'Effect': 'Allow', 'Action': 'ec2:RunInstances', 'Condition': {'StringEquals': PIN},
     'Resource': ['arn:aws:ec2:' + REGION + '::image/ami-0123456789abcdef0', ARN + 'subnet/' + PERMISSIONS['private_subnet_id'], ARN + 'network-interface/*']},
    {'Sid': 'CreateTaggedMachines', 'Effect': 'Allow', 'Action': ['ec2:RunInstances', 'ec2:CreateVolume'],
     'Resource': [ARN + 'instance/*', ARN + 'volume/*'], 'Condition': {'StringEquals': dict(PIN, **{'aws:RequestTag/KitEnvironment': ENV})}},
    {'Sid': 'SecurityGroupInApprovedVpc', 'Effect': 'Allow', 'Action': 'ec2:CreateSecurityGroup', 'Condition': {'StringEquals': PIN},
     'Resource': ARN + 'vpc/' + PERMISSIONS['vpc_id']},
    {'Sid': 'ManageOwned', 'Effect': 'Allow', 'Action': ['ec2:StartInstances', 'ec2:TerminateInstances'], 'Resource': ARN + '*/*',
     'Condition': {'StringEquals': dict(PIN, **{'ec2:ResourceTag/KitEnvironment': ENV})}}]}


def problems(policy):
    return foundation_policy_problems(policy, REGION, ENV, PERMISSIONS, account_id=ACCOUNT)


class FoundationPolicy(unittest.TestCase):
    def test_the_expected_shape_passes(self):
        self.assertEqual(problems(POLICY), [])

    def mutated(self, index, **change):
        policy = copy.deepcopy(POLICY)
        policy['Statement'][index].update(change)
        return policy

    def test_each_kind_of_overreach_is_reported(self):
        cases = {
            'iam action': self.mutated(1, Action='iam:PassRole'),
            's3 action': self.mutated(1, Action='s3:GetObject'),
            'quota wildcard resource': self.mutated(1, Resource='*'),
            'other account quota': self.mutated(1, Resource='arn:aws:servicequotas:' + REGION + ':222222222222:ec2/L-1216C47A'),
            'other quota': self.mutated(1, Resource='arn:aws:servicequotas:' + REGION + ':' + ACCOUNT + ':ec2/L-00000000'),
            'ec2 wildcard': self.mutated(5, Action='ec2:*'),
            'bare wildcard': self.mutated(5, Action='*'),
            'other region': self.mutated(0, Condition={'StringEquals': {'aws:RequestedRegion': 'eu-west-1'}}),
            'no region': self.mutated(0, Condition={}),
            'other environment': self.mutated(5, Condition={'StringEquals': dict(PIN, **{'ec2:ResourceTag/KitEnvironment': 'other'})}),
            'untagged mutation on everything': self.mutated(5, Condition={'StringEquals': PIN}),
            'deny statement': self.mutated(0, Effect='Deny'),
            'unapproved vpc': self.mutated(4, Resource=ARN + 'vpc/vpc-0fffffffffffffff0'),
        }
        for name, policy in cases.items():
            with self.subTest(name):
                self.assertTrue(problems(policy), name + ' was not reported')


if __name__ == '__main__':
    unittest.main()


ZONE = 'ZEXAMPLE12345'
DOMAIN = 'selection-env.sandbox.fixture.invalid'
DNS = {'zone_id': ZONE, 'names': {DOMAIN, '*.' + DOMAIN}}
ZONE_ARN = 'arn:aws:route53:::hostedzone/' + ZONE
DNS_STATEMENTS = [
    {'Sid': 'ReadDnsZone', 'Effect': 'Allow', 'Action': ['route53:GetHostedZone', 'route53:ListResourceRecordSets'], 'Resource': ZONE_ARN},
    {'Sid': 'ReadDnsChange', 'Effect': 'Allow', 'Action': 'route53:GetChange', 'Resource': 'arn:aws:route53:::change/*'},
    {'Sid': 'ManageOwnDnsRecords', 'Effect': 'Allow', 'Action': 'route53:ChangeResourceRecordSets', 'Resource': ZONE_ARN,
     'Condition': {'ForAllValues:StringEquals': {
         'route53:ChangeResourceRecordSetsNormalizedRecordNames': [DOMAIN, '\\052.' + DOMAIN],
         'route53:ChangeResourceRecordSetsRecordTypes': ['A'],
         'route53:ChangeResourceRecordSetsActions': ['CREATE', 'UPSERT', 'DELETE']}}}]

ACME_STATEMENTS = [
    {'Sid': 'FindDnsZone', 'Effect': 'Allow', 'Action': ['route53:ListHostedZones', 'route53:ListHostedZonesByName'], 'Resource': '*'},
    {'Sid': 'ManageOwnAcmeChallenge', 'Effect': 'Allow', 'Action': 'route53:ChangeResourceRecordSets', 'Resource': ZONE_ARN,
     'Condition': {'ForAllValues:StringEquals': {
         'route53:ChangeResourceRecordSetsNormalizedRecordNames': ['_acme-challenge.' + DOMAIN],
         'route53:ChangeResourceRecordSetsRecordTypes': ['TXT'],
         'route53:ChangeResourceRecordSetsActions': ['UPSERT', 'DELETE']}}}]


class FoundationDnsPolicy(unittest.TestCase):
    def policy(self, **changes):
        value = copy.deepcopy(POLICY)
        value['Statement'] += copy.deepcopy(DNS_STATEMENTS)
        for index, change in changes.items():
            value['Statement'][int(index)].update(change)
        return value

    def check(self, policy, dns=DNS):
        return foundation_policy_problems(policy, REGION, ENV, PERMISSIONS, dns, ACCOUNT)

    def test_the_three_exact_statements_pass(self):
        self.assertEqual(self.check(self.policy()), [])

    def test_dns_statements_are_refused_without_a_configured_zone(self):
        self.assertTrue(self.check(self.policy(), dns=None))
        self.assertTrue(foundation_policy_problems(self.policy(), REGION, ENV, PERMISSIONS, account_id=ACCOUNT))

    def test_every_widening_of_the_dns_scope_is_reported(self):
        wide = {'ForAllValues:StringEquals': dict(DNS_STATEMENTS[2]['Condition']['ForAllValues:StringEquals'])}
        def condition(**edit):
            value = copy.deepcopy(wide)
            value['ForAllValues:StringEquals'].update(edit)
            return {'Condition': value}
        cases = {
            'other zone': {'6': {'Resource': 'arn:aws:route53:::hostedzone/ZOTHER00000'}},
            'every zone': {'8': {'Resource': 'arn:aws:route53:::hostedzone/*'}},
            'extra name': {'8': condition(**{'route53:ChangeResourceRecordSetsNormalizedRecordNames': [DOMAIN, '\\052.' + DOMAIN, 'prod.example.org']})},
            'only the apex': {'8': condition(**{'route53:ChangeResourceRecordSetsNormalizedRecordNames': [DOMAIN]})},
            'any record type': {'8': condition(**{'route53:ChangeResourceRecordSetsRecordTypes': ['A', 'CNAME']})},
            'unexpected change action': {'8': condition(**{'route53:ChangeResourceRecordSetsActions': ['UPSERT', 'IMPORT']})},
            'no condition': {'8': {'Condition': {}}},
            'wildcard action': {'8': {'Action': 'route53:*'}},
            'zone creation': {'8': {'Action': 'route53:CreateHostedZone'}},
            'read everywhere': {'6': {'Resource': '*'}},
            'change status everywhere': {'7': {'Resource': '*'}},
            'mixed with ec2': {'8': {'Action': ['route53:ChangeResourceRecordSets', 'ec2:RunInstances']}},
        }
        for name, edits in cases.items():
            with self.subTest(name):
                self.assertTrue(self.check(self.policy(**edits)), name + ' was not reported')


class DnsPolicyUpdate(unittest.TestCase):
    def pair(self, extra=None, drop=None):
        before = {'name': 'sandboxkit-foundation-x', 'role': 'r', 'policy': json.dumps(POLICY)}
        grown = copy.deepcopy(POLICY)
        grown['Statement'] += copy.deepcopy(DNS_STATEMENTS)
        if extra:
            grown['Statement'].append(extra)
        if drop is not None:
            grown['Statement'].pop(drop)
        return before, {'name': 'sandboxkit-foundation-x', 'role': 'r', 'policy': json.dumps(grown)}

    def test_adding_exactly_the_three_dns_statements_is_an_allowed_update(self):
        self.assertTrue(gains_only_dns_statements(*self.pair()))

    def test_any_other_change_is_not(self):
        self.assertFalse(gains_only_dns_statements(*self.pair(extra={'Sid': 'Extra', 'Effect': 'Allow', 'Action': 'ec2:RunInstances', 'Resource': '*'})))
        self.assertFalse(gains_only_dns_statements(*self.pair(drop=0)))
        before, after = self.pair()
        self.assertFalse(gains_only_dns_statements(before, dict(after, role='other')))
        self.assertFalse(gains_only_dns_statements(before, dict(after, name='other')))
        weakened = json.loads(after['policy'])
        weakened['Statement'][1]['Resource'] = '*'
        self.assertFalse(gains_only_dns_statements(before, dict(after, policy=json.dumps(weakened))))
        self.assertFalse(gains_only_dns_statements(before, before))  # nothing gained


class QuotaPolicyUpdate(unittest.TestCase):
    def pair(self, statement=None):
        old = copy.deepcopy(POLICY)
        old['Statement'].pop(1)
        new = copy.deepcopy(old)
        quota = copy.deepcopy(POLICY['Statement'][1] if statement is None else statement)
        quota['Sid'] = 'ReadEc2StandardQuota'
        new['Statement'].insert(1, quota)
        before = {'name': 'sandboxkit-foundation-test', 'role': 'r', 'policy': json.dumps(old)}
        after = {'name': 'sandboxkit-foundation-test', 'role': 'r', 'policy': json.dumps(new)}
        return before, after

    def test_exact_quota_read_addition_is_allowed(self):
        self.assertTrue(gains_only_quota_statement(*self.pair(), REGION, ACCOUNT))

    def test_wider_quota_or_policy_change_is_refused(self):
        broad = copy.deepcopy(POLICY['Statement'][1])
        broad['Resource'] = '*'
        self.assertFalse(gains_only_quota_statement(*self.pair(broad), REGION, ACCOUNT))
        before, after = self.pair()
        self.assertFalse(gains_only_quota_statement(before, dict(after, name='other'), REGION, ACCOUNT))
        self.assertFalse(gains_only_quota_statement(before, before, REGION, ACCOUNT))


class ReferenceDnsPolicy(unittest.TestCase):
    """The reference profile adds iam-observ and rancher to the apex and wildcard; each name set is exact."""
    NAMES = {DOMAIN, '*.' + DOMAIN, 'iam-observ.' + DOMAIN, 'rancher.' + DOMAIN}
    DNS4 = {'zone_id': ZONE, 'names': NAMES}

    def policy(self, names):
        value = copy.deepcopy(POLICY)
        value['Statement'] += copy.deepcopy(DNS_STATEMENTS)
        value['Statement'][-1]['Condition']['ForAllValues:StringEquals']['route53:ChangeResourceRecordSetsNormalizedRecordNames'] = names
        return value

    def test_the_four_names_pass_and_any_other_set_is_reported(self):
        four = [DOMAIN, '\\052.' + DOMAIN, 'iam-observ.' + DOMAIN, 'rancher.' + DOMAIN]
        self.assertEqual(foundation_policy_problems(self.policy(four), REGION, ENV, PERMISSIONS, self.DNS4, ACCOUNT), [])
        for label, names in (('two only', four[:2]), ('extra name', four + ['prod.example.org']), ('unnormalized wildcard', [DOMAIN, '*.' + DOMAIN, four[2], four[3]])):
            with self.subTest(label):
                self.assertTrue(foundation_policy_problems(self.policy(names), REGION, ENV, PERMISSIONS, self.DNS4, ACCOUNT))
        # a selection environment's two-name policy is not accepted where four are configured, and the reverse
        self.assertTrue(foundation_policy_problems(self.policy(four[:2]), REGION, ENV, PERMISSIONS, self.DNS4, ACCOUNT))
        self.assertTrue(foundation_policy_problems(self.policy(four), REGION, ENV, PERMISSIONS, DNS, ACCOUNT))


class AcmeStatements(unittest.TestCase):
    def policy(self, acme=None):
        value = copy.deepcopy(POLICY)
        value['Statement'] += copy.deepcopy(DNS_STATEMENTS) + copy.deepcopy(ACME_STATEMENTS if acme is None else acme)
        return value

    def check(self, policy):
        return foundation_policy_problems(policy, REGION, ENV, PERMISSIONS, DNS, ACCOUNT)

    def test_the_exact_issuance_statements_pass(self):
        self.assertEqual(self.check(self.policy()), [])

    def test_every_widening_of_issuance_is_reported(self):
        def with_condition(**edit):
            statements = copy.deepcopy(ACME_STATEMENTS)
            statements[1]['Condition']['ForAllValues:StringEquals'].update(edit)
            return statements
        def edited(index, **change):
            statements = copy.deepcopy(ACME_STATEMENTS)
            statements[index].update(change)
            return statements
        cases = {
            'other challenge name': with_condition(**{'route53:ChangeResourceRecordSetsNormalizedRecordNames': ['_acme-challenge.prod.example.org']}),
            'challenge plus other name': with_condition(**{'route53:ChangeResourceRecordSetsNormalizedRecordNames': ['_acme-challenge.' + DOMAIN, 'www.' + DOMAIN]}),
            'any record type': with_condition(**{'route53:ChangeResourceRecordSetsRecordTypes': ['TXT', 'A']}),
            'create action': with_condition(**{'route53:ChangeResourceRecordSetsActions': ['CREATE', 'UPSERT']}),
            'other zone': edited(1, Resource='arn:aws:route53:::hostedzone/ZOTHER00000'),
            'zone lookup narrowed oddly': edited(0, Resource=ZONE_ARN),
            'zone lookup with extra action': edited(0, Action=['route53:ListHostedZones', 'route53:ListHostedZonesByName', 'route53:CreateHostedZone']),
            'zone lookup with condition': edited(0, Condition={'StringEquals': {'aws:RequestedRegion': REGION}}),
        }
        for name, acme in cases.items():
            with self.subTest(name):
                self.assertTrue(self.check(self.policy(acme)), name + ' was not reported')

    def pair(self, extra=None, drop=None):
        before_policy = copy.deepcopy(POLICY)
        before_policy['Statement'] += copy.deepcopy(DNS_STATEMENTS)
        after_policy = copy.deepcopy(before_policy)
        after_policy['Statement'] += copy.deepcopy(ACME_STATEMENTS)
        if extra:
            after_policy['Statement'].append(extra)
        if drop is not None:
            after_policy['Statement'].pop(drop)
        make = lambda policy: {'name': 'sandboxkit-foundation-x', 'role': 'r', 'policy': json.dumps(policy)}
        return make(before_policy), make(after_policy)

    def test_adding_exactly_the_two_statements_is_an_allowed_update(self):
        self.assertTrue(gains_only_acme_statements(*self.pair()))

    def test_any_other_change_is_not(self):
        self.assertFalse(gains_only_acme_statements(*self.pair(extra={'Sid': 'Extra', 'Effect': 'Allow', 'Action': 'ec2:RunInstances', 'Resource': '*'})))
        self.assertFalse(gains_only_acme_statements(*self.pair(drop=-1)))
        before, after = self.pair()
        self.assertFalse(gains_only_acme_statements(before, dict(after, role='other')))
        self.assertFalse(gains_only_acme_statements(before, before))

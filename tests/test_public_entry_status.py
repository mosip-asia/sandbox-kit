import os
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import public_entry_status as status

DOMAIN = 'example-rdi.sandbox.example.org'
LB = {'DNSName': 'sbk-public-aaaa-1234.elb.ap-south-1.amazonaws.com', 'CanonicalHostedZoneId': 'ZLB'}
PUBLIC = [{'IpProtocol': 'tcp', 'FromPort': 443, 'ToPort': 443, 'CidrIpv4': '0.0.0.0/0'}]


def alias(label, target=LB['DNSName'] + '.'):
    return {'Name': '%s.%s.' % (label, DOMAIN), 'Type': 'A',
            'AliasTarget': {'DNSName': target, 'HostedZoneId': 'ZLB', 'EvaluateTargetHealth': False}}


class Classify(unittest.TestCase):
    def test_the_four_states(self):
        self.assertEqual(status.classify(None, [], DOMAIN, orphans=False)[0], 'absent')
        self.assertEqual(status.classify(None, [], DOMAIN, orphans=True)[0], 'partial')
        self.assertEqual(status.classify(None, [], DOMAIN)[0], 'unknown')
        self.assertEqual(status.classify(LB, [], DOMAIN, [])[0], 'closed')
        self.assertEqual(status.classify(LB, [], DOMAIN, [], orphans=True)[0], 'partial')
        self.assertEqual(status.classify(LB, [alias('register'), alias('iam')], DOMAIN, PUBLIC)[0], 'published')
        self.assertEqual(status.classify(LB, [], DOMAIN, PUBLIC)[0], 'partial')
        self.assertEqual(status.classify(LB, [alias('register'), alias('iam')], DOMAIN, [])[0], 'partial')
        self.assertEqual(status.classify(LB, [], DOMAIN)[0], 'unknown')

    def test_anything_else_is_partial_never_published(self):
        for label, balancer, records in (('one alias', LB, [alias('register')]),
                                         ('alias elsewhere', LB, [alias('register'), alias('iam', 'other.elb.amazonaws.com.')]),
                                         ('records without a load balancer', None, [alias('register'), alias('iam')])):
            with self.subTest(label=label):
                self.assertEqual(status.classify(balancer, records, DOMAIN, PUBLIC)[0], 'partial')

    def test_unrelated_records_and_the_environment_wildcard_are_ignored(self):
        records = [{'Name': '\\052.%s.' % DOMAIN, 'Type': 'A', 'AliasTarget': {'DNSName': 'x.'}}, {'Name': 'other.%s.' % DOMAIN}]
        self.assertEqual(status.classify(LB, records, DOMAIN, [])[0], 'closed')

    def test_conflicting_records_or_missing_load_balancer_name_are_not_published(self):
        records = [alias('register'), alias('iam')]
        for balancer, rows in ((LB, records + [dict(alias('iam'), Type='AAAA')]),
                               ({}, [alias('register', ''), alias('iam', '')]),
                               (LB, [alias('register'), dict(alias('iam'), AliasTarget={'DNSName': LB['DNSName'], 'HostedZoneId': 'OTHER', 'EvaluateTargetHealth': False})])):
            with self.subTest(balancer=balancer, records=rows):
                self.assertEqual(status.classify(balancer, rows, DOMAIN, PUBLIC)[0], 'partial')

    def test_the_name_is_the_one_the_entry_policy_uses(self):
        import hashlib
        self.assertEqual(status.entry_name('sandboxkit'), 'sbk-public-' + hashlib.sha256(b'sandboxkit').hexdigest()[:12])


class Main(unittest.TestCase):
    def run_main(self, selected, read):
        with patch.dict(os.environ, {'KIT_ENVIRONMENT': 'sandboxkit'}, clear=False), \
                patch('kit_environments.selected_public_applications', return_value=selected), \
                patch.object(status, 'read', side_effect=read), patch('builtins.print') as printed:
            os.environ.pop('GITHUB_STEP_SUMMARY', None)
            status.main()
        return printed.call_args.args[0]

    def test_an_unselected_environment_is_reported_without_any_aws_read(self):
        read = MagicMock()
        self.assertEqual(self.run_main([], read), '- Public entry: **not configured**')
        read.assert_not_called()

    def test_a_read_failure_is_reported_by_class_only_and_does_not_raise(self):
        def broken(*args):
            raise RuntimeError('arn:aws:secret-detail-that-must-not-print')
        line = self.run_main(['register-id', 'iam'], broken)
        self.assertEqual(line, '- Public entry: **unknown** (RuntimeError)')


class LiveReads(unittest.TestCase):
    def test_reads_all_rule_pages_and_does_not_report_open_entry_closed(self):
        session = MagicMock()
        elb, route53, ec2 = MagicMock(), MagicMock(), MagicMock()
        session.client.side_effect = lambda service, **kwargs: {'elbv2': elb, 'route53': route53, 'ec2': ec2}[service]
        elb.describe_load_balancers.return_value = {'LoadBalancers': [dict(LB, SecurityGroups=['sg-123'])]}
        route53.get_paginator.side_effect = lambda name: MagicMock(**{'paginate.return_value': [{'ResourceRecordSets': []}] if name == 'list_resource_record_sets' else [{'HostedZones': []}]})
        ec2.get_paginator.return_value.paginate.return_value = [
            {'SecurityGroupRules': [{'IsEgress': True}]},
            {'SecurityGroupRules': [dict(PUBLIC[0], IsEgress=False)]},
        ]
        balancer, records, ingress, orphans = status.read('example-rdi', DOMAIN, 'ZONE', 'region', session=session)
        self.assertEqual(status.classify(balancer, records, DOMAIN, ingress)[0], 'partial')

    def test_an_orphaned_target_group_prevents_an_absent_result(self):
        class NotFound(Exception):
            pass
        session = MagicMock()
        elb, route53, ec2 = MagicMock(), MagicMock(), MagicMock()
        session.client.side_effect = lambda service, **kwargs: {'elbv2': elb, 'route53': route53, 'ec2': ec2}[service]
        elb.exceptions.LoadBalancerNotFoundException = NotFound
        elb.describe_load_balancers.side_effect = NotFound()
        elb.describe_target_groups.return_value = {'TargetGroups': [{'TargetGroupName': 'orphan'}]}
        route53.get_paginator.side_effect = lambda name: MagicMock(**{'paginate.return_value': [{'ResourceRecordSets': []}] if name == 'list_resource_record_sets' else [{'HostedZones': []}]})
        ec2.get_paginator.return_value.paginate.return_value = [{'SecurityGroups': []}]
        balancer, records, ingress, orphans = status.read('example-rdi', DOMAIN, 'ZONE', 'region', session=session)
        self.assertEqual(status.classify(balancer, records, DOMAIN, ingress, orphans)[0], 'partial')

    def test_private_zone_prevents_absent_result(self):
        class NotFound(Exception):
            pass
        session = MagicMock()
        elb, route53, ec2 = MagicMock(), MagicMock(), MagicMock()
        session.client.side_effect = lambda service, **kwargs: {'elbv2': elb, 'route53': route53, 'ec2': ec2}[service]
        elb.exceptions.LoadBalancerNotFoundException = NotFound
        elb.describe_load_balancers.side_effect = NotFound()
        elb.describe_target_groups.return_value = {'TargetGroups': []}
        route53.get_paginator.side_effect = lambda name: MagicMock(**{'paginate.return_value': [{'ResourceRecordSets': []}] if name == 'list_resource_record_sets' else [{'HostedZones': [{'Name': 'iam.' + DOMAIN + '.', 'Config': {'PrivateZone': True}}]}]})
        ec2.get_paginator.return_value.paginate.return_value = [{'SecurityGroups': []}]
        balancer, records, ingress, orphans = status.read('example-rdi', DOMAIN, 'ZONE', 'region', session=session)
        self.assertEqual(status.classify(balancer, records, DOMAIN, ingress, orphans)[0], 'partial')


if __name__ == '__main__':
    unittest.main()

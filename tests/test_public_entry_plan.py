"""Check a synthetic Terraform-produced plan and reject risky changes to it."""
import copy
import json
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]
import public_entry_plan as guard
from kit_environments import environment

PUBLISHER = 'hackathon-small'      # selects public access in the synthetic configuration


class PublicEntrySavedPlan(unittest.TestCase):
    def test_prepare_apply_is_limited_to_deploy_in_reviewed_environment(self):
        import reference_capacity as capacity

        review = {'public_entry_action': 'prepare', 'public_entry_scope': {'environment': PUBLISHER}}
        commands = SimpleNamespace(environment=PUBLISHER)
        with patch.object(capacity.PublicEntryPlan, 'verify_binary', return_value={'resource_changes': []}), \
                patch.object(capacity.SavedPlan, 'apply', autospec=True) as apply:
            with self.assertRaisesRegex(ValueError, 'requires deploy'):
                capacity.capacity_stage('cleanup', review, commands)
            with self.assertRaisesRegex(ValueError, 'another environment'):
                capacity.capacity_stage('deploy', review, SimpleNamespace(environment='different-environment'))
            apply.assert_not_called()

            result = capacity.capacity_stage('deploy', review, commands)
            self.assertEqual(result, {'public_entry_action': 'prepare', 'entry_prepared': True,
                                      'runtime_accepted': False})
            apply.assert_called_once()
            plan, phase = apply.call_args.args
            self.assertIsInstance(plan, capacity.PublicEntryPlan)
            self.assertEqual(phase, 'public-entry-prepare-apply')

    def test_publication_and_rollback_require_matching_dispatch_actions(self):
        import reference_capacity as capacity

        commands = SimpleNamespace(environment=PUBLISHER)
        for operation, allowed, refused in [('publish', 'deploy', 'cleanup'),
                                            ('unpublish', 'cleanup', 'deploy')]:
            with self.subTest(operation=operation), patch.object(capacity, f'{operation}_entry') as execute:
                review = {'public_entry_action': operation, 'public_entry_scope': {'environment': PUBLISHER}}
                with self.assertRaisesRegex(ValueError, f'requires the {allowed} action'):
                    capacity.capacity_stage(refused, review, commands)
                execute.assert_not_called()
                capacity.capacity_stage(allowed, review, commands)
                execute.assert_called_once()

    def test_cleanup_partial_security_group_with_both_arn_and_id(self):
        import reference_capacity as capacity

        group_id = 'sg-0123456789abcdef0'
        vpc_id = 'vpc-0123456789abcdef0'
        source = '198.51.100.24/32'
        plan = Mock()
        plan.review = {'public_entry_action': 'smoke-cleanup', 'approved': True,
                       'authorization_id': 'reviewed', 'tfvars_path': 'inputs',
                       'tfvars_sha256': 'digest', 'public_entry_scope': {'vpc_id': vpc_id, 'smoke_source_cidr': source}}
        plan.verify_binary.return_value = {'resource_changes': [{
            'mode': 'managed', 'address': guard.PREFIX + 'aws_security_group.entry[0]',
            'change': {'before': {'id': group_id, 'arn': 'arn:aws:ec2:example:security-group/' + group_id}},
        }, {'mode': 'managed', 'address': guard.PREFIX + guard.SMOKE_INGRESS}]}
        inventory = {'load_balancer': None, 'target_group': None,
                     'entry_group': {'GroupId': group_id, 'VpcId': vpc_id,
                                     'IpPermissions': [{'IpRanges': [{'CidrIp': source}]}]}}
        rule = {'CidrIpv4': source, 'IpProtocol': 'tcp', 'FromPort': 443, 'ToPort': 443}
        read_rules = Mock(return_value={'SecurityGroupRules': [rule]})
        with patch.multiple(capacity, read_bound=Mock(return_value=b'{}'),
                            validate_public_entry_review=Mock(), _verify_smoke_role=Mock(),
                            _smoke_entry_inventory=Mock(return_value=inventory),
                            _smoke_dns_inventory=Mock(), aws=read_rules), patch.object(capacity.SavedPlan, 'apply') as apply:
            result = capacity.cleanup_smoke_entry(plan, SimpleNamespace(environment=PUBLISHER))
            rule['ToPort'] = 444
            with self.assertRaisesRegex(ValueError, 'ingress outside'):
                capacity.cleanup_smoke_entry(plan, SimpleNamespace(environment=PUBLISHER))
        self.assertEqual(read_rules.call_count, 2)
        apply.assert_called_once_with(plan, 'public-entry-smoke-cleanup-apply')
        self.assertTrue(result['smoke_entry_removed'])

    def test_smoke_dns_recheck_rejects_route53_wildcard_name(self):
        import reference_capacity as capacity

        scope = {'domain': 'sandboxkit.sandbox.example.org', 'public_zone_id': 'Z1234567890ABC'}
        commands = SimpleNamespace()
        wildcard = r'\052.' + scope['domain'] + '.'
        with patch.object(capacity, 'aws', return_value={'ResourceRecordSets': [{'Name': wildcard, 'Type': 'A'}]}):
            with self.assertRaisesRegex(ValueError, 'environment wildcard'):
                capacity._smoke_dns_inventory(commands, scope, expected_names=set(), reject_wildcard=True)

    def test_publication_verification_binds_live_inventory_to_plan_ids(self):
        import reference_capacity as capacity
        import kit_environments
        from rdi_public_config import rdi_public
        patcher = patch.object(kit_environments, 'load', return_value=rdi_public(kit_environments.load()))   # an RDI publication, whose inventory holds eleven hosts
        patcher.start()
        self.addCleanup(patcher.stop)

        plan = json.loads((KIT / 'tests/fixtures/public-entry-publish-plan.json').read_text())
        ids = [f'i-{number:017x}' for number in range(11)]
        for index, host_id in enumerate(ids):
            plan['resource_changes'].append({
                'address': f'module.foundation[0].aws_instance.host["host-{index}"]',
                'mode': 'managed', 'change': {'before': {'id': host_id}},
            })
        scope = {'environment': capacity.REF['id'], 'domain': capacity.REF['domain'],
                 'support_id': ids[0], 'support_ip': '10.0.3.10', 'subnet_ids': ['subnet-0123456789abcdef0']}
        review = {'public_entry_scope': scope, 'public_entry_action': 'publish'}
        with patch('public_entry_verify.observe_prepared', return_value={'snapshot': True}) as observe, \
                patch('public_entry_verify.verify_prepared', return_value={'prepared_entry_verified': True}) as verify:
            result = capacity.verify_live_publication_target(plan, review, None)
            self.assertTrue(result['prepared_entry_verified'])
            live_scope = observe.call_args.args[0]
            self.assertEqual(live_scope['host_ids'], ids)
            lb = next(row for row in plan['resource_changes'] if row['address'] == guard.PREFIX + 'aws_lb.entry[0]')
            self.assertEqual(live_scope['load_balancer_arn'], lb['change']['before']['arn'])
            verify.assert_called_once_with({'snapshot': True}, live_scope)
            plan['resource_changes'].pop()
            with self.assertRaisesRegex(ValueError, 'complete retained host inventory'):
                capacity.verify_live_publication_target(plan, review, None)

    def test_publish_does_not_apply_when_isolated_listener_fails(self):
        import reference_capacity as capacity

        commands = SimpleNamespace(environment=PUBLISHER)
        plan = Mock(review={'public_entry_action': 'publish'}, spec=['review', 'verify_binary'])
        with patch.object(capacity, 'verify_live_publication_target'), \
                patch.object(capacity, 'verify_publication_register_image'), \
                patch.object(capacity, 'verify_private_name_resolution', return_value={'vpc_dns_resolves_privately': True}), \
                patch.object(capacity, 'verify_isolated_listener', side_effect=ValueError('listener rejected')) as listener, \
                patch.object(capacity.SavedPlan, 'apply') as apply:
            with self.assertRaisesRegex(ValueError, 'listener rejected'):
                capacity.publish_entry(plan, commands)
            apply.assert_not_called()
            listener.side_effect = None
            listener.return_value = {'private_configuration_sha256': 'a' * 64}
            self.assertTrue(capacity.publish_entry(plan, commands)['publication_applied'])
            apply.assert_called_once_with(plan, 'public-entry-publish-apply')

    def test_publication_fails_if_private_nginx_configuration_changes(self):
        import reference_capacity as capacity
        commands = SimpleNamespace(environment=PUBLISHER)
        plan = Mock(review={'public_entry_action': 'publish'}, spec=['review', 'verify_binary'])
        with patch.object(capacity, 'verify_live_publication_target'), patch.object(capacity, 'verify_publication_register_image'), \
                patch.object(capacity, 'verify_private_name_resolution', return_value={'vpc_dns_resolves_privately': True}), \
                patch.object(capacity, 'verify_isolated_listener', side_effect=[{'private_configuration_sha256': 'a'},
                                                                                {'private_configuration_sha256': 'b'}]), \
                patch.object(capacity.SavedPlan, 'apply') as apply:
            with self.assertRaisesRegex(ValueError, 'changed during publication'):
                capacity.publish_entry(plan, commands)
            apply.assert_called_once()

    def test_publish_never_applies_if_register_image_guard_fails(self):
        import reference_capacity as capacity
        commands = SimpleNamespace(environment=PUBLISHER)
        plan = Mock(review={'public_entry_action': 'publish'}, spec=['review', 'verify_binary'])
        with patch.object(capacity, 'verify_live_publication_target'), \
                patch.object(capacity, 'verify_publication_register_image', side_effect=ValueError('unreviewed image')), \
                patch.object(capacity, 'verify_isolated_listener') as listener, patch.object(capacity.SavedPlan, 'apply') as apply:
            with self.assertRaisesRegex(ValueError, 'unreviewed image'):
                capacity.publish_entry(plan, commands)
            listener.assert_not_called()
            apply.assert_not_called()

    def test_unpublish_applies_only_after_live_rule_and_aliases_match(self):
        import reference_capacity as capacity

        decoded = json.loads((KIT / 'tests/fixtures/public-entry-unpublish-plan.json').read_text())
        records = []
        for row in decoded['resource_changes']:
            before = row['change'].get('before')
            if '.public[' in row['address']:
                alias = before['alias'][0]
                records.append({'Name': before['name'], 'Type': 'A', 'AliasTarget': {
                    'DNSName': alias['name'], 'HostedZoneId': alias['zone_id'], 'EvaluateTargetHealth': False,
                }})
            if row['address'] == guard.PREFIX + guard.SMOKE_INGRESS:
                before['security_group_rule_id'] = 'sgr-' + '1' * 17
                group = before['security_group_id'] = 'sg-' + '2' * 17
        domain = records[0]['Name'].rstrip('.').split('.', 1)[1]
        commands = SimpleNamespace(environment=PUBLISHER)
        plan = Mock(review={'public_entry_action': 'unpublish', 'public_entry_scope': {
            'domain': domain, 'public_zone_id': 'Z1234567890ABC'}}, spec=['review', 'verify_binary'])
        plan.verify_binary.return_value = decoded
        account, environment = capacity.REF['account'], PUBLISHER
        identity = {'Account': account, 'Arn': f'arn:aws:sts::{account}:assumed-role/sandboxkit-actions-env-{environment}/test'}
        rules = {'SecurityGroupRules': [{'GroupId': group, 'SecurityGroupRuleId': 'sgr-' + '1' * 17,
                                        'IsEgress': False, 'IpProtocol': 'tcp', 'FromPort': 443,
                                        'ToPort': 443, 'CidrIpv4': '0.0.0.0/0'}]}
        with patch.object(capacity.SavedPlan, 'apply') as apply, \
                patch.object(capacity, 'aws', side_effect=[
                    identity, {'ResourceRecordSets': records}, rules, {'SecurityGroupRules': []},
                    {'ResourceRecordSets': []}, {'HostedZones': []},
                ]):
            self.assertFalse(capacity.unpublish_entry(plan, commands)['public_dns'])
            apply.assert_called_once_with(plan, 'public-entry-unpublish-apply')
        records[0]['AliasTarget']['DNSName'] = 'foreign.example.invalid'
        with patch.object(capacity.SavedPlan, 'apply') as apply, \
                patch.object(capacity, 'aws', side_effect=[identity, {'ResourceRecordSets': records}]):
            with self.assertRaisesRegex(ValueError, 'aliases differ'):
                capacity.unpublish_entry(plan, commands)
            apply.assert_not_called()

    def test_verify_only_stage_redecodes_the_bound_binary(self):
        import reference_capacity as capacity

        scope = {'environment': PUBLISHER, 'domain': environment(PUBLISHER)['domain'],
                 'vpc_id': 'vpc-0123456789abcdef0', 'subnet_ids': ['subnet-0123456789abcdef0'],
                 'smoke_source_cidr': '8.8.4.4/32', 'public_zone_id': 'Z1234567890ABC'}
        review = {'approved': True, 'authorization_id': 'reviewed', 'capacity_apply_allowed': False,
                  'public_entry_scope': scope, 'public_entry_action': 'smoke-create',
                  'allowed_addresses': [], 'plan_path': 'saved.plan', 'plan_json_path': 'saved.json',
                  'plan_json_sha256': 'bound-digest'}
        plan = {'resource_changes': []}
        inputs = {'configuration': {'environment_id': PUBLISHER, 'profile': 'rdi-reference'},
                  'foundation': None,
                  'public_entry': {'public_subnet_ids': scope['subnet_ids'], 'publish_dns': True,
                                   'smoke_source_cidr': scope['smoke_source_cidr'], 'vpc_id': scope['vpc_id']}}
        command = Mock(return_value=b'{"resource_changes":[]}')
        with patch.object(capacity, 'capacity_plan_inputs', return_value=(plan, inputs)), \
                patch.object(capacity.PublicEntryPlan, 'verify'), \
                patch.object(capacity, 'create_smoke_entry', return_value={'smoke_entry_created': True}) as create, \
                patch('reference_runtime.read_bound', return_value=b'{"resource_changes":[]}'):
            outcome = capacity.capacity_stage('verify', review, SimpleNamespace(environment=PUBLISHER, invoke=command))
            self.assertFalse(outcome['capacity_applied'])
            self.assertIn('show', command.call_args.args[1])
            command.return_value = b'{"resource_changes":[{}]}'
            with self.assertRaisesRegex(ValueError, 'actual Terraform binary'):
                capacity.capacity_stage('verify', review, SimpleNamespace(environment=PUBLISHER, invoke=command))
            self.assertEqual(capacity.capacity_stage('deploy', review, SimpleNamespace(environment=PUBLISHER, invoke=command)), {'smoke_entry_created': True})
            create.assert_called_once()


class PublicEntryPlan(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads((KIT / 'tests/fixtures/public-entry-prepare-plan.json').read_text())
        self.scope = {'environment': 'fixture-rdi', 'domain': 'fixture-rdi.labs.example.invalid',
                      'vpc_id': 'vpc-0123456789abcdef0',
                      'subnet_ids': ['subnet-1123456789abcdef0', 'subnet-2123456789abcdef0'],
                      'support_id': 'i-0123456789abcdef0', 'support_ip': '10.0.3.10', 'shared_base': 'fixture-base'}
        self.public_zone_id = 'Z1234567890ABC'

    def row(self, plan, address):
        return next(row for row in plan['resource_changes'] if row['address'] == guard.PREFIX + address)

    def test_smoke_cleanup_accepts_an_already_absent_entry_without_support_changes(self):
        plan = {'resource_changes': []}
        result = guard.validate_smoke_destroy(
            plan, environment=self.scope['environment'], domain=self.scope['domain'], vpc_id=self.scope['vpc_id'],
            subnet_ids=self.scope['subnet_ids'], shared_base=self.scope['shared_base'],
            smoke_source_cidr='8.8.4.4/32', public_zone_id=self.public_zone_id)
        self.assertTrue(result['already_absent'])

    def test_terraform_mock_plan_is_closed_and_not_authorized(self):
        result = guard.validate_prepare(self.plan, **self.scope)
        self.assertEqual(result, {'public_resources': 10, 'public_ingress': False, 'public_dns': False, 'apply_authorized': False})

    def test_smoke_create_and_cleanup_bind_one_source_and_no_other_changes(self):
        source = '8.8.4.4/32'
        plan = copy.deepcopy(self.plan)
        plan['resource_changes'] = [
            row for row in plan['resource_changes'] if row['address'][len(guard.PREFIX):] in guard.SMOKE_ADDRESSES
        ]
        entry_group = self.row(plan, 'aws_security_group.entry[0]')['change']['after']
        plan['resource_changes'].append({
            'address': guard.PREFIX + guard.SMOKE_INGRESS, 'mode': 'managed',
            'type': 'aws_vpc_security_group_ingress_rule',
            'change': {'actions': ['create'], 'before': None,
                       'after': {'tags': entry_group['tags'], 'ip_protocol': 'tcp', 'from_port': 443, 'to_port': 443,
                                 'cidr_ipv4': source, 'security_group_id': entry_group['id']},
                       'after_unknown': {'security_group_id': True}},
        })
        for label in ('register', 'iam'):
            hostname = f'{label}.{self.scope["domain"]}'
            plan['resource_changes'].append({
                'address': guard.PREFIX + f'aws_route53_record.public["{hostname}"]', 'mode': 'managed',
                'type': 'aws_route53_record',
                'change': {'actions': ['create'], 'before': None,
                           'after': {'name': hostname, 'zone_id': self.public_zone_id, 'type': 'A',
                                     'ttl': None, 'records': [], 'alias': [{'name': None, 'zone_id': None,
                                                                          'evaluate_target_health': False}]},
                           'after_unknown': {'alias': [{'name': True, 'zone_id': True}]}}})

        scope = dict(self.scope, smoke_source_cidr=source, public_zone_id=self.public_zone_id)
        smoke_scope = {key: scope[key] for key in ('environment', 'domain', 'vpc_id', 'subnet_ids', 'shared_base', 'smoke_source_cidr')}
        smoke_scope['public_zone_id'] = self.public_zone_id
        self.assertTrue(guard.validate_smoke_prepare(plan, **smoke_scope)['public_dns'])
        prepare = plan
        destroy = copy.deepcopy(plan)
        for row in destroy['resource_changes']:
            row['change'] = {'actions': ['delete'], 'before': row['change']['after'], 'after': None}
        lb_arn = 'arn:aws:elasticloadbalancing:ap-south-1:111122223333:loadbalancer/net/fixture/0123456789abcdef'
        target_arn = 'arn:aws:elasticloadbalancing:ap-south-1:111122223333:targetgroup/fixture/0123456789abcdef'
        self.row(destroy, 'aws_lb.entry[0]')['change']['before']['arn'] = lb_arn
        self.row(destroy, 'aws_lb.entry[0]')['change']['before']['dns_name'] = 'fixture.elb.amazonaws.com'
        self.row(destroy, 'aws_lb.entry[0]')['change']['before']['zone_id'] = 'ZELB123456789'
        self.row(destroy, 'aws_lb_target_group.entry[0]')['change']['before']['arn'] = target_arn
        listener = self.row(destroy, 'aws_lb_listener.https[0]')['change']['before']
        listener['load_balancer_arn'] = lb_arn
        listener['default_action'][0]['target_group_arn'] = target_arn
        for label in ('register', 'iam'):
            hostname = f'{label}.{self.scope["domain"]}'
            record = self.row(destroy, f'aws_route53_record.public["{hostname}"]')['change']['before']
            record['alias'][0].update(name='fixture.elb.amazonaws.com', zone_id='ZELB123456789')
            record['ttl'] = 0  # a refreshed alias record reports ttl 0 in its prior state
        guard.validate_smoke_destroy(destroy, **smoke_scope)
        for ttl in (60, True):
            with self.subTest(ttl=ttl):
                bad = copy.deepcopy(destroy)
                self.row(bad, f'aws_route53_record.public["register.{self.scope["domain"]}"]')['change']['before']['ttl'] = ttl
                with self.assertRaisesRegex(ValueError, 'reviewed partial resource scope'):
                    guard.validate_smoke_destroy(bad, **smoke_scope)
        scenarios = (
            {'terraform_data.scope[0]'},
            {'terraform_data.scope[0]', 'aws_security_group.entry[0]'},
            {'terraform_data.scope[0]', 'aws_security_group.entry[0]', guard.SMOKE_INGRESS},
            {'terraform_data.scope[0]', 'aws_security_group.entry[0]', 'aws_lb.entry[0]',
             'aws_lb_target_group.entry[0]'},
            set(guard.SMOKE_ADDRESSES) | {
                f'aws_route53_record.public["register.{self.scope["domain"]}"]',
                f'aws_route53_record.public["iam.{self.scope["domain"]}"]'},
        )
        for subset in scenarios:
            partial = copy.deepcopy(destroy)
            partial['resource_changes'] = [row for row in partial['resource_changes']
                                           if row['address'][len(guard.PREFIX):] in subset]
            with self.subTest(subset=subset):
                guard.validate_smoke_destroy(partial, **smoke_scope)
        # After a partial create, a refresh lists the standalone smoke rule inside the group's own ingress attribute.
        partial = copy.deepcopy(destroy)
        subset = {'terraform_data.scope[0]', 'aws_security_group.entry[0]', guard.SMOKE_INGRESS, 'aws_lb_target_group.entry[0]'}
        partial['resource_changes'] = [row for row in partial['resource_changes'] if row['address'][len(guard.PREFIX):] in subset]
        group = self.row(partial, 'aws_security_group.entry[0]')['change']['before']
        group['ingress'] = [{'cidr_blocks': [source], 'description': '', 'from_port': 443, 'ipv6_cidr_blocks': [],
                             'prefix_list_ids': [], 'protocol': 'tcp', 'security_groups': [], 'self': False, 'to_port': 443}]
        guard.validate_smoke_destroy(partial, **smoke_scope)
        for tamper in ({'cidr_blocks': ['0.0.0.0/0']}, {'from_port': 22, 'to_port': 22}, {'self': True},
                       {'security_groups': ['sg-0123456789abcdef0']}):
            with self.subTest(tamper=tamper):
                bad = copy.deepcopy(partial)
                self.row(bad, 'aws_security_group.entry[0]')['change']['before']['ingress'][0].update(tamper)
                with self.assertRaisesRegex(ValueError, 'reviewed partial resource scope'):
                    guard.validate_smoke_destroy(bad, **smoke_scope)
        extra = copy.deepcopy(partial)
        self.row(extra, 'aws_security_group.entry[0]')['change']['before']['ingress'] *= 2
        with self.assertRaisesRegex(ValueError, 'reviewed partial resource scope'):
            guard.validate_smoke_destroy(extra, **smoke_scope)
        orphan = copy.deepcopy(partial)
        orphan['resource_changes'] = [row for row in orphan['resource_changes']
                                      if row['address'][len(guard.PREFIX):] != guard.SMOKE_INGRESS]
        with self.assertRaisesRegex(ValueError, 'reviewed partial resource scope'):
            guard.validate_smoke_destroy(orphan, **smoke_scope)
        unrelated = {'address': 'aws_instance.unrelated', 'mode': 'managed', 'change': {'actions': ['update']}}
        prepare['resource_changes'].append(unrelated)
        destroy['resource_changes'].append(unrelated)
        with self.assertRaisesRegex(ValueError, 'unrelated'):
            guard.validate_prepare(prepare, **scope)
        with self.assertRaisesRegex(ValueError, 'unrelated'):
            guard.validate_smoke_destroy(destroy, **scope)

    def test_unexpected_owners_and_actions_are_refused(self):
        for change in ('missing', 'duplicate', 'public_rule', 'public_dns', 'replace', 'type'):
            plan = copy.deepcopy(self.plan)
            if change == 'missing':
                plan['resource_changes'].pop()
            elif change == 'duplicate':
                plan['resource_changes'].append(copy.deepcopy(plan['resource_changes'][0]))
            elif change in ('public_rule', 'public_dns'):
                extra = copy.deepcopy(plan['resource_changes'][0])
                extra['address'] = guard.PREFIX + ('aws_vpc_security_group_ingress_rule.entry_https[0]' if change == 'public_rule'
                                                    else 'aws_route53_record.public["register.fixture-rdi.labs.example.invalid"]')
                plan['resource_changes'].append(extra)
            elif change == 'replace':
                plan['resource_changes'][0]['change']['actions'] = ['delete', 'create']
            else:
                plan['resource_changes'][0]['type'] = 'aws_instance'
            with self.subTest(change=change), self.assertRaises(ValueError):
                guard.validate_prepare(plan, **self.scope)

    def test_changed_target_network_dns_and_ownership_are_refused(self):
        mutations = [
            ('aws_lb.entry[0]', 'internal', True),
            ('aws_lb.entry[0]', 'subnets', ['subnet-fffffffffffffffff']),
            ('aws_lb_listener.https[0]', 'protocol', 'TLS'),
            ('aws_lb_target_group.entry[0]', 'port', 443),
            ('aws_lb_target_group_attachment.support[0]', 'target_id', 'i-fffffffffffffffff'),
            ('aws_vpc_security_group_egress_rule.entry_to_support[0]', 'cidr_ipv4', '0.0.0.0/0'),
            ('aws_vpc_security_group_ingress_rule.support_from_entry[0]', 'cidr_ipv4', '0.0.0.0/0'),
            ('aws_security_group.entry[0]', 'ingress', [{'cidr_blocks': ['0.0.0.0/0']}]),
            ('aws_security_group.target[0]', 'vpc_id', 'vpc-fffffffffffffffff'),
        ]
        for address, field, value in mutations:
            plan = copy.deepcopy(self.plan)
            self.row(plan, address)['change']['after'][field] = value
            with self.subTest(address=address, field=field), self.assertRaises(ValueError):
                guard.validate_prepare(plan, **self.scope)
        plan = copy.deepcopy(self.plan)
        self.row(plan, 'aws_lb.entry[0]')['change']['after']['tags']['KitEnvironment'] = 'foreign'
        with self.assertRaises(ValueError):
            guard.validate_prepare(plan, **self.scope)
        plan = copy.deepcopy(self.plan)
        self.row(plan, 'aws_lb_target_group.entry[0]')['change']['after']['health_check'][0]['enabled'] = False
        with self.assertRaises(ValueError):
            guard.validate_prepare(plan, **self.scope)
        plan = copy.deepcopy(self.plan)
        self.row(plan, 'aws_lb_listener.https[0]')['change']['after']['default_action'][0]['forward'] = [{'target_group': []}]
        with self.assertRaises(ValueError):
            guard.validate_prepare(plan, **self.scope)

    def test_computed_security_group_references_require_unknown_markers(self):
        plan = copy.deepcopy(self.plan)
        for address in ('aws_security_group.entry[0]', 'aws_security_group.target[0]'):
            self.row(plan, address)['change']['after']['id'] = None
            self.row(plan, address)['change']['after_unknown']['id'] = True
        for address, fields in (
                ('aws_lb.entry[0]', ('security_groups',)),
                ('aws_vpc_security_group_egress_rule.entry_to_support[0]', ('security_group_id',)),
                ('aws_vpc_security_group_ingress_rule.support_from_entry[0]', ('security_group_id', 'referenced_security_group_id'))):
            row = self.row(plan, address)['change']
            for field in fields:
                row['after'][field] = None
                row['after_unknown'][field] = True
        guard.validate_prepare(plan, **self.scope)
        self.row(plan, 'aws_lb.entry[0]')['change']['after_unknown']['security_groups'] = False
        with self.assertRaises(ValueError):
            guard.validate_prepare(plan, **self.scope)


class PublicEntryPublication(unittest.TestCase):
    def setUp(self):
        self.scope = {'environment': 'example-rdi', 'domain': 'example-rdi.sandbox.example.org',
                      'vpc_id': 'vpc-0123456789abcdef0',
                      'subnet_ids': ['subnet-0123456789abcdef0', 'subnet-1123456789abcdef0'],
                      'support_id': 'i-0123456789abcdef0', 'support_ip': '10.0.3.10',
                      'shared_base': 'example-base', 'public_zone_id': 'Z1234567890ABC'}

    def plan(self, action):
        plan = json.loads((KIT / ('tests/fixtures/public-entry-' + action + '-plan.json')).read_text())
        if action == 'publish':
            generated = json.loads((KIT / 'tests/fixtures/public-entry-private-dns-plans.json').read_text())['publish_plan']
            plan['resource_changes'].extend(copy.deepcopy(row) for row in generated['resource_changes']
                                            if '.private[' in row['address'])
        return plan

    def row(self, plan, address):
        return next(row for row in plan['resource_changes'] if row['address'] == guard.PREFIX + address)

    def test_terraform_mock_publication_and_unpublication_plans(self):
        for action in ('publish', 'unpublish'):
            with self.subTest(action=action):
                self.assertEqual(guard.validate_publication_change(self.plan(action), action, **self.scope),
                                 {'public_resources': 17 if action == 'publish' else 13, 'action': action, 'apply_authorized': False})

    def test_publication_refuses_missing_private_dns_owners(self):
        plan = self.plan('publish')
        plan['resource_changes'] = [row for row in plan['resource_changes'] if '.private[' not in row['address']]
        with self.assertRaisesRegex(ValueError, 'unexpected or missing resource owners'):
            guard.validate_publication_change(plan, 'publish', **self.scope)

    def test_private_dns_publication_and_unpublication(self):
        tags = {'KitEnvironment': self.scope['environment'], 'KitSharedBase': self.scope['shared_base'],
                'KitProfile': 'rdi-reference', 'ManagedBy': 'mosip-sandbox-kit',
                'created-by-sandbox-kit': 'true',
                'sandbox-kit-environment': self.scope['environment'] + '-sandbox-kit'}
        for action in ('publish', 'unpublish'):
            plan = self.plan(action)
            if action == 'publish':
                plan['resource_changes'] = [row for row in plan['resource_changes'] if '.private[' not in row['address']]
            for label in ('iam', 'register'):
                hostname = label + '.' + self.scope['domain']
                for kind, value in (
                    ('aws_route53_zone', {'name': hostname, 'id': 'Z1234567890ABC',
                                          'vpc': [{'vpc_id': self.scope['vpc_id']}], 'tags': tags}),
                    ('aws_route53_record', {'name': hostname, 'zone_id': 'Z1234567890ABC',
                                            'type': 'A', 'ttl': 300, 'records': [self.scope['support_ip']]}),
                ):
                    change = {'actions': ['create' if action == 'publish' else 'delete'],
                              'before': None if action == 'publish' else value,
                              'after': value if action == 'publish' else None}
                    plan['resource_changes'].append({'mode': 'managed', 'type': kind,
                                                     'address': guard.PREFIX + f'{kind}.private["{hostname}"]',
                                                     'change': change})
            guard.validate_publication_change(plan, action, **self.scope)
            side = 'after' if action == 'publish' else 'before'
            self.row(plan, f'aws_route53_record.private["iam.{self.scope["domain"]}"]')['change'][side]['records'] = ['10.0.9.9']
            with self.assertRaisesRegex(ValueError, 'Private DNS record'):
                guard.validate_publication_change(plan, action, **self.scope)

    def test_provider_generated_private_dns_lifecycle_plans(self):
        plans = json.loads((KIT / 'tests/fixtures/public-entry-private-dns-plans.json').read_text())
        for action in ('publish', 'unpublish'):
            self.assertEqual(guard.validate_publication_change(plans[action + '_plan'], action, **self.scope)['public_resources'], 17)
        self.assertTrue(guard.validate_destroy(plans['destroy_plan'], **self.scope)['was_published'])

    def test_publish_and_unpublish_refuse_unrelated_infrastructure_changes(self):
        for action in ('publish', 'unpublish'):
            plan = self.plan(action)
            unrelated = {'address': 'aws_instance.unrelated', 'mode': 'managed',
                         'change': {'actions': ['no-op'], 'before': {'id': 'example'}, 'after': {'id': 'example'}}}
            plan['resource_changes'].append(unrelated)
            guard.validate_publication_change(plan, action, **self.scope)
            unrelated['change']['actions'] = ['update']
            with self.subTest(action=action), self.assertRaisesRegex(ValueError, 'unrelated'):
                guard.validate_publication_change(plan, action, **self.scope)

    def test_publication_refuses_drift_or_a_different_target(self):
        domain = self.scope['domain']
        for change in ('base_update', 'missing_alias', 'wrong_rule_port', 'wrong_rule_source', 'wrong_zone', 'wrong_alias', 'different_lb'):
            plan = self.plan('publish')
            if change == 'base_update':
                self.row(plan, 'aws_lb.entry[0]')['change']['actions'] = ['update']
            elif change == 'missing_alias':
                plan['resource_changes'] = [row for row in plan['resource_changes'] if 'public["iam.' not in row['address']]
            elif change == 'wrong_rule_port':
                self.row(plan, 'aws_vpc_security_group_ingress_rule.entry_https[0]')['change']['after']['to_port'] = 8443
            elif change == 'wrong_rule_source':
                self.row(plan, 'aws_vpc_security_group_ingress_rule.entry_https[0]')['change']['after']['cidr_ipv4'] = '10.0.0.0/8'
            elif change == 'wrong_zone':
                self.row(plan, 'aws_route53_record.public["iam.%s"]' % domain)['change']['after']['zone_id'] = 'ZOTHER123456'
            elif change == 'wrong_alias':
                self.row(plan, 'aws_route53_record.public["iam.%s"]' % domain)['change']['after']['alias'][0]['name'] = 'other.elb.amazonaws.com'
            else:
                self.row(plan, 'aws_lb.entry[0]')['change']['after']['internal'] = True
            with self.subTest(change=change), self.assertRaises(ValueError):
                guard.validate_publication_change(plan, 'publish', **self.scope)

    def test_unpublication_checks_the_preexisting_records(self):
        plan = self.plan('unpublish')
        address = 'aws_route53_record.public["iam.%s"]' % self.scope['domain']
        self.row(plan, address)['change']['before']['alias'][0]['name'] = 'foreign.elb.amazonaws.com'
        with self.assertRaises(ValueError):
            guard.validate_publication_change(plan, 'unpublish', **self.scope)

    def test_refreshed_group_rules_and_disabled_stickiness_are_accepted(self):
        def rule(port, cidrs=(), groups=()):
            return {'protocol': 'tcp', 'from_port': port, 'to_port': port, 'cidr_blocks': list(cidrs), 'security_groups': list(groups),
                    'ipv6_cidr_blocks': [], 'prefix_list_ids': [], 'self': False, 'description': ''}

        for action in ('publish', 'unpublish'):
            plan = self.plan(action)
            change = lambda address: self.row(plan, address)['change']
            entry, target = (change('aws_security_group.%s[0]' % name)['after'] for name in ('entry', 'target'))
            rules = {'entry-egress': rule(8443, cidrs=[self.scope['support_ip'] + '/32']),
                     'target-ingress': rule(8443, groups=[entry['id']])}
            if action == 'unpublish':
                rules['entry-ingress'] = rule(443, cidrs=['0.0.0.0/0'])
            for address, field, key in (('aws_security_group.entry[0]', 'egress', 'entry-egress'),
                                        ('aws_security_group.entry[0]', 'ingress', 'entry-ingress'),
                                        ('aws_security_group.target[0]', 'ingress', 'target-ingress'),
                                        ('aws_lb_target_group.entry[0]', 'stickiness', None)):
                value = [rules[key]] if key in rules else [] if key else [{'enabled': False, 'type': 'source_ip'}]
                for side in ('before', 'after'):
                    change(address)[side][field] = copy.deepcopy(value)
            with self.subTest(action=action):
                guard.validate_publication_change(plan, action, **self.scope)
                for address, field, patch_value in (('aws_security_group.target[0]', 'ingress', {'from_port': 22}),
                                                    ('aws_security_group.entry[0]', 'egress', {'cidr_blocks': ['0.0.0.0/0']}),
                                                    ('aws_lb_target_group.entry[0]', 'stickiness', {'enabled': True})):
                    bad = copy.deepcopy(plan)
                    for side in ('before', 'after'):
                        self.row(bad, address)['change'][side][field][0].update(patch_value)
                    with self.assertRaisesRegex(ValueError, 'closed reviewed scope'):
                        guard.validate_publication_change(bad, action, **self.scope)
                if action == 'publish':
                    bad = copy.deepcopy(plan)
                    for side in ('before', 'after'):
                        self.row(bad, 'aws_security_group.entry[0]')['change'][side]['ingress'] = [rule(443, cidrs=['0.0.0.0/0'])]
                    with self.assertRaisesRegex(ValueError, 'closed reviewed scope'):
                        guard.validate_publication_change(bad, action, **self.scope)

    def test_refreshed_alias_ttl_is_accepted_only_for_removal(self):
        for action in ('publish', 'unpublish'):
            plan = self.plan(action)
            side = 'after' if action == 'publish' else 'before'
            for label in ('iam', 'register'):
                self.row(plan, 'aws_route53_record.public["%s.%s"]' % (label, self.scope['domain']))['change'][side]['ttl'] = 0
            if action == 'unpublish':
                guard.validate_publication_change(plan, action, **self.scope)
                self.row(plan, 'aws_route53_record.public["iam.%s"]' % self.scope['domain'])['change'][side]['ttl'] = False
            with self.assertRaises(ValueError):
                guard.validate_publication_change(plan, action, **self.scope)

    def test_destroy_plan_requires_exact_owners_and_reviewed_prior_values(self):
        plan = self.plan('destroy')
        self.assertEqual(guard.validate_destroy(plan, **self.scope),
                         {'public_resources': 13, 'was_published': True, 'apply_authorized': False})
        prepared = copy.deepcopy(plan)
        prepared['resource_changes'] = [row for row in prepared['resource_changes']
                                        if '.public[' not in row['address'] and 'entry_https' not in row['address']]
        self.assertEqual(guard.validate_destroy(prepared, **self.scope),
                         {'public_resources': 10, 'was_published': False, 'apply_authorized': False})
        for mutation in ('foreign_dns', 'unsafe_zone', 'unexpected_owner', 'replace'):
            candidate = copy.deepcopy(plan)
            if mutation == 'foreign_dns':
                address = 'aws_route53_record.public["iam.%s"]' % self.scope['domain']
                self.row(candidate, address)['change']['before']['alias'][0]['name'] = 'foreign.elb.amazonaws.com'
            elif mutation == 'unsafe_zone':
                address = 'aws_route53_record.public["iam.%s"]' % self.scope['domain']
                self.row(candidate, address)['change']['before']['zone_id'] = 'Z9999999999ABC'
            elif mutation == 'unexpected_owner':
                extra = copy.deepcopy(candidate['resource_changes'][0])
                extra['address'] = guard.PREFIX + 'aws_lb.other[0]'
                candidate['resource_changes'].append(extra)
            else:
                candidate['resource_changes'][0]['change']['actions'] = ['delete', 'create']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                guard.validate_destroy(candidate, **self.scope)


if __name__ == '__main__':
    unittest.main()

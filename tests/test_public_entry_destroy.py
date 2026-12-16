"""The production entry removal: the support-group transition, the teardown row check and the destroy executor."""
import copy
import json
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import public_entry_plan as guard

PUBLISHER = 'hackathon-small'      # selects public access in the synthetic configuration
OTHER = 'sg-0aaaaaaaaaaaaaaaa'


def support_row(environment, before_groups, after_groups, actions=('update',), support_id='i-0123456789abcdef0', ip='10.0.3.10'):
    name = environment + '-main-support-1'
    base = {'id': support_id, 'private_ip': ip, 'associate_public_ip_address': False, 'public_ip': None,
            'tags': {'Name': name, 'KitEnvironment': environment}}
    return {'address': 'module.foundation[0].aws_instance.host["%s"]' % name, 'mode': 'managed', 'type': 'aws_instance',
            'change': {'actions': list(actions), 'before': dict(base, vpc_security_group_ids=before_groups),
                       'after': dict(base, vpc_security_group_ids=after_groups)}}


class Fixture(unittest.TestCase):
    scope = {'environment': 'example-rdi', 'domain': 'example-rdi.sandbox.example.org', 'vpc_id': 'vpc-0123456789abcdef0',
             'subnet_ids': ['subnet-0123456789abcdef0', 'subnet-1123456789abcdef0'], 'support_id': 'i-0123456789abcdef0',
             'support_ip': '10.0.3.10', 'shared_base': 'example-base', 'public_zone_id': 'Z1234567890ABC'}
    target = 'sg-0123456789abcdef0'  # the target group's security group id in the fixtures

    def destroy_plan(self):
        return json.loads((KIT / 'tests/fixtures/public-entry-destroy-plan.json').read_text())

    def with_support(self, plan, before, after, **kwargs):
        plan = copy.deepcopy(plan)
        plan['resource_changes'].append(support_row(self.scope['environment'], before, after, **kwargs))
        return plan


class SupportTransition(Fixture):
    def test_destroy_detaches_only_the_target_group_and_validates_the_entry_deletions(self):
        plan = self.with_support(self.destroy_plan(), [OTHER, self.target], [OTHER])
        result = guard.validate_support_group_transition(plan, action='destroy', scope=self.scope)
        self.assertEqual(result, {'public_resources': 13, 'was_published': True, 'apply_authorized': False})

    def test_destroy_refuses_any_other_security_group_change(self):
        for label, before, after in (('adds a group', [OTHER, self.target], [OTHER, 'sg-0bbbbbbbbbbbbbbbb']),
                                     ('keeps the target', [OTHER, self.target], [OTHER, self.target]),
                                     ('drops the other group', [OTHER, self.target], [])):
            with self.subTest(label=label), self.assertRaises(ValueError):
                guard.validate_support_group_transition(self.with_support(self.destroy_plan(), before, after), action='destroy', scope=self.scope)

    def test_destroy_refuses_a_different_support_host_or_an_unrelated_change(self):
        plan = self.with_support(self.destroy_plan(), [OTHER, self.target], [OTHER], support_id='i-0fedcba9876543210')
        with self.assertRaises(ValueError):
            guard.validate_support_group_transition(plan, action='destroy', scope=self.scope)
        plan = self.with_support(self.destroy_plan(), [OTHER, self.target], [OTHER])
        plan['resource_changes'].append({'address': 'aws_instance.unrelated', 'mode': 'managed', 'change': {'actions': ['update']}})
        with self.assertRaisesRegex(ValueError, 'unrelated'):
            guard.validate_support_group_transition(plan, action='destroy', scope=self.scope)

    def test_an_already_absent_entry_must_leave_main_support_unchanged(self):
        plan = {'resource_changes': [support_row(self.scope['environment'], [OTHER], [OTHER], actions=('no-op',))]}
        result = guard.validate_support_group_transition(plan, action='destroy', scope=self.scope)
        self.assertTrue(result['already_absent'])
        plan = {'resource_changes': [support_row(self.scope['environment'], [OTHER], [OTHER, self.target])]}
        with self.assertRaises(ValueError):
            guard.validate_support_group_transition(plan, action='destroy', scope=self.scope)

    def test_interrupted_publication_with_one_missing_alias_can_be_removed(self):
        plan = self.destroy_plan()
        plan['resource_changes'] = [row for row in plan['resource_changes'] if 'register.example-rdi' not in row['address']]
        result = guard.validate_support_group_transition(self.with_support(plan, [OTHER, self.target], [OTHER]), action='destroy', scope=self.scope)
        self.assertEqual(result['public_resources'], 12)
        tampered = copy.deepcopy(plan)
        next(row for row in tampered['resource_changes'] if 'aws_lb.entry' in row['address'])['change']['before']['name'] = 'unrelated'
        with self.assertRaisesRegex(ValueError, 'identity or links'):
            guard.validate_support_group_transition(self.with_support(tampered, [OTHER, self.target], [OTHER]), action='destroy', scope=self.scope)

    def test_interrupted_early_prepare_without_a_target_group_leaves_host_unchanged(self):
        rows = [row for row in self.destroy_plan()['resource_changes'] if row['address'] == guard.PREFIX + 'terraform_data.scope[0]']
        plan = self.with_support({'resource_changes': rows}, [OTHER], [OTHER], actions=('no-op',))
        self.assertEqual(guard.validate_support_group_transition(plan, action='destroy', scope=self.scope)['public_resources'], 1)

    def test_partial_cleanup_rejects_tampered_owner_identities_and_links(self):
        base = self.destroy_plan()
        base['resource_changes'] = [row for row in base['resource_changes'] if 'register.example-rdi' not in row['address']]
        cases = (
            ('aws_security_group.entry', 'name', 'other'),
            ('aws_lb.entry', 'subnets', ['subnet-fffffffffffffffff']),
            ('aws_lb_target_group.entry', 'vpc_id', 'vpc-fffffffffffffffff'),
            ('aws_lb_listener.https', 'load_balancer_arn', 'unrelated'),
            ('aws_lb_target_group_attachment.support', 'target_id', 'i-fffffffffffffffff'),
            ('aws_vpc_security_group_ingress_rule.entry_https', 'cidr_ipv4', '10.0.0.0/8'),
            ('aws_route53_record.public', 'zone_id', 'ZOTHER123456'),
            ('terraform_data.scope', 'input', 'other.example.org'),
        )
        for match, field, value in cases:
            with self.subTest(owner=match):
                plan = copy.deepcopy(base)
                row = next(row for row in plan['resource_changes'] if match in row['address'])
                row['change']['before'][field] = value
                with self.assertRaises(ValueError):
                    guard.validate_support_group_transition(self.with_support(plan, [OTHER, self.target], [OTHER]), action='destroy', scope=self.scope)

    def test_prepare_attaches_only_the_new_target_group(self):
        prepare = json.loads((KIT / 'tests/fixtures/public-entry-prepare-plan.json').read_text())
        scope = {'environment': 'fixture-rdi', 'domain': 'fixture-rdi.labs.example.invalid', 'vpc_id': 'vpc-0123456789abcdef0',
                 'subnet_ids': ['subnet-1123456789abcdef0', 'subnet-2123456789abcdef0'], 'support_id': 'i-0123456789abcdef0',
                 'support_ip': '10.0.3.10', 'shared_base': 'fixture-base'}
        good = copy.deepcopy(prepare)
        good['resource_changes'].append(support_row('fixture-rdi', [OTHER], [OTHER, self.target]))
        self.assertEqual(guard.validate_support_group_transition(good, action='prepare', scope=scope)['public_resources'], 10)
        bad = copy.deepcopy(prepare)
        bad['resource_changes'].append(support_row('fixture-rdi', [OTHER], [OTHER, 'sg-0bbbbbbbbbbbbbbbb']))
        with self.assertRaisesRegex(ValueError, 'only the reviewed target group'):
            guard.validate_support_group_transition(bad, action='prepare', scope=scope)

    def test_opaque_prepare_requires_matching_inputs_and_exact_baseline(self):
        plan = json.loads((KIT / 'tests/fixtures/public-entry-prepare-plan.json').read_text())
        scope = {'environment': 'fixture-rdi', 'domain': 'fixture-rdi.labs.example.invalid', 'vpc_id': 'vpc-0123456789abcdef0',
                 'subnet_ids': ['subnet-1123456789abcdef0', 'subnet-2123456789abcdef0'], 'support_id': 'i-0123456789abcdef0',
                 'support_ip': '10.0.3.10', 'shared_base': 'fixture-base', 'support_security_group_ids': [OTHER]}
        target = next(row for row in plan['resource_changes'] if row['address'] == guard.PREFIX + 'aws_security_group.target[0]')
        target['change']['after']['id'] = None
        target['change']['after_unknown'] = {'id': True}
        host = support_row('fixture-rdi', [OTHER], None)
        host['change']['after_unknown'] = {'vpc_security_group_ids': True, 'metadata_options': [{}]}
        foundation = {'address': 'aws_security_group.foundation[0]', 'mode': 'managed', 'type': 'aws_security_group',
                      'change': {'actions': ['no-op'], 'before': {'id': OTHER, 'vpc_id': scope['vpc_id']},
                                 'after': {'id': OTHER, 'vpc_id': scope['vpc_id']}}}
        plan['resource_changes'].extend([host, foundation])
        with patch.object(guard, 'validate_prepare', return_value={'checked': True}):
            self.assertEqual(guard.validate_support_group_transition(plan, action='prepare', scope=scope,
                                                                     opaque_attach_inputs_match=True), {'checked': True})
            with self.assertRaisesRegex(ValueError, 'reviewed inputs and baseline'):
                guard.validate_support_group_transition(plan, action='prepare', scope=scope)
            for change in ('baseline', 'foundation', 'other_unknown', 'target_unknown'):
                bad = copy.deepcopy(plan)
                bad_scope = copy.deepcopy(scope)
                if change == 'baseline':
                    bad_scope['support_security_group_ids'] = ['sg-0bbbbbbbbbbbbbbbb']
                elif change == 'foundation':
                    bad['resource_changes'][-1]['change']['before']['vpc_id'] = 'vpc-fffffffffffffffff'
                elif change == 'other_unknown':
                    bad['resource_changes'][-2]['change']['after_unknown']['private_ip'] = True
                else:
                    next(row for row in bad['resource_changes'] if row['address'] == target['address'])['change']['after_unknown']['id'] = False
                with self.subTest(change=change), self.assertRaises(ValueError):
                    guard.validate_support_group_transition(bad, action='prepare', scope=bad_scope, opaque_attach_inputs_match=True)

    def test_retained_support_groups_are_enforced_before_and_after_removal(self):
        scope = dict(self.scope, support_security_group_ids=[OTHER])
        good = self.with_support(self.destroy_plan(), [OTHER, self.target], [OTHER])
        guard.validate_support_group_transition(good, action='destroy', scope=scope)
        bad_scope = dict(scope, support_security_group_ids=['sg-0bbbbbbbbbbbbbbbb'])
        with self.assertRaisesRegex(ValueError, 'retained inventory'):
            guard.validate_support_group_transition(good, action='destroy', scope=bad_scope)


class TeardownRows(Fixture):
    def rows(self):
        return [row for row in self.destroy_plan()['resource_changes'] if row['address'].startswith(guard.PREFIX)]

    def test_full_teardown_refuses_publication_but_accepts_closed_or_partial_entry(self):
        rows = self.rows()
        zone = next(row for row in rows if '.public[' in row['address'])['change']['before']['zone_id']
        with self.assertRaisesRegex(ValueError, 'Unpublish'):
            guard.validate_teardown_rows(rows, self.scope['environment'], zone)
        prepared = [row for row in rows if '.public[' not in row['address'] and 'entry_https' not in row['address']]
        self.assertEqual(guard.validate_teardown_rows(prepared, self.scope['environment'])['public_resources'], 10)
        self.assertEqual(guard.validate_teardown_rows(rows[:2], self.scope['environment'])['public_resources'], 2)

    def test_anything_that_is_not_a_plain_delete_of_a_reviewed_owner_is_refused(self):
        env = self.scope['environment']
        cases = {}
        rows = self.rows(); rows[0]['change']['actions'] = ['update']; cases['update'] = rows
        rows = self.rows(); rows[0]['address'] = guard.PREFIX + 'aws_instance.other'; rows[0]['type'] = 'aws_instance'; cases['unexpected owner'] = rows
        rows = self.rows(); rows.append(copy.deepcopy(rows[0])); cases['duplicate'] = rows
        rows = self.rows(); rows[0]['address'] = 'aws_lb.entry[0]'; cases['outside the module'] = rows
        rows = self.rows()
        target = next(row for row in rows if 'security_group.entry' in row['address'])
        target['change']['before']['tags'] = {'KitEnvironment': 'another-env'}; cases['another environment'] = rows
        rows = self.rows(); rows[0]['change']['after'] = {'x': 1}; cases['not a deletion'] = rows
        for label, bad in cases.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                guard.validate_teardown_rows(bad, env)

    def test_an_alias_is_refused_before_teardown(self):
        rows = self.rows()
        with self.assertRaisesRegex(ValueError, 'Unpublish'):
            guard.validate_teardown_rows(rows, self.scope['environment'], 'ZOTHER123456')


class CapacityTeardown(Fixture):
    def plan_and_addresses(self):
        rows = [row for row in self.destroy_plan()['resource_changes'] if row['address'].startswith(guard.PREFIX)]
        return {'resource_changes': rows}, [row['address'] for row in rows]

    def test_entry_rows_are_refused_outside_a_disposal_and_checked_inside_one(self):
        import reference_capacity as capacity
        plan, addresses = self.plan_and_addresses()
        with self.assertRaisesRegex(ValueError, 'dedicated lifecycle review'):
            capacity.validate_capacity(plan, addresses, disposal=False)
        zone = {'zone_id': next(row for row in plan['resource_changes'] if '.public[' in row['address'])['change']['before']['zone_id'], 'names': set()}
        with patch.object(capacity, 'REF', dict(capacity.REF, id=self.scope['environment'])), \
                patch.object(capacity, 'dns_records', return_value=zone), patch.object(capacity, 'assert_plan', return_value='accepted') as accepted:
            with self.assertRaisesRegex(ValueError, 'Unpublish'):
                capacity.validate_capacity(plan, addresses, disposal=True)
            plan['resource_changes'] = [row for row in plan['resource_changes'] if '.public[' not in row['address'] and 'entry_https' not in row['address']]
            addresses = [row['address'] for row in plan['resource_changes']]
            self.assertEqual(capacity.validate_capacity(plan, addresses, disposal=True), 'accepted')
            accepted.assert_called_once()
            bad = copy.deepcopy(plan)
            bad['resource_changes'][0]['change']['actions'] = ['update']
            with self.assertRaisesRegex(ValueError, 'only delete'):
                capacity.validate_capacity(bad, addresses, disposal=True)


class DestroyExecutor(Fixture):
    def setUp(self):
        import reference_capacity as capacity
        self.capacity = capacity
        self.review = {'public_entry_action': 'destroy', 'approved': True, 'authorization_id': 'user-x', 'public_entry_scope': dict(self.scope),
                       'tfvars_path': '/x', 'tfvars_sha256': 'x'}
        self.plan = SimpleNamespace(review=self.review, verify_binary=lambda name: self.decoded)
        self.commands = SimpleNamespace(environment=PUBLISHER)
        self.decoded = {'resource_changes': [{'address': 'module.public_entry.aws_lb.entry[0]', 'mode': 'managed'}]}
        self.calls = []

    def run_destroy(self, review=None, commands=None):
        capacity = self.capacity
        with patch.object(capacity, 'read_bound', return_value=b'{}'), \
                patch.object(capacity, 'validate_public_entry_review', side_effect=lambda *a, **k: self.calls.append('review')), \
                patch.object(capacity, '_verify_smoke_role', side_effect=lambda *a: self.calls.append('role')), \
                patch.object(capacity, '_smoke_entry_inventory', side_effect=lambda *a, **k: self.calls.append(('entry', k))), \
                patch.object(capacity, '_smoke_dns_inventory', side_effect=lambda *a, **k: self.calls.append(('dns', k))), \
                patch.object(capacity, '_require_no_private_entry_zones'), \
                patch.object(capacity.SavedPlan, 'apply', side_effect=lambda plan, phase: self.calls.append(phase)):
            self.plan.review = review or self.review
            return capacity.destroy_entry(self.plan, commands or self.commands)

    def test_it_validates_applies_and_then_proves_the_entry_and_the_aliases_are_gone(self):
        result = self.run_destroy()
        self.assertEqual(result, {'public_entry_action': 'destroy', 'entry_removed': True, 'already_absent': False, 'public_dns': False})
        self.assertEqual([c if isinstance(c, str) else c[0] for c in self.calls], ['review', 'role', 'public-entry-destroy-apply', 'entry', 'dns'])
        self.assertEqual(self.calls[-2][1], {'required': False, 'production': True})
        self.assertEqual(self.calls[-1][1], {'expected_names': set()})

    def test_an_attached_target_group_is_detached_before_the_apply(self):
        row = support_row(PUBLISHER, [OTHER, self.target], [OTHER])
        row['change']['before']['primary_network_interface_id'] = 'eni-0123456789abcdef0'
        self.review['public_entry_scope']['environment'] = PUBLISHER
        self.decoded['resource_changes'].append(row)
        self.commands.invoke = lambda phase, argv: self.calls.append((phase, argv))
        self.run_destroy()
        names = [c if isinstance(c, str) else c[0] for c in self.calls]
        self.assertLess(names.index('public-entry-detach-target-group'), names.index('public-entry-destroy-apply'))
        argv = self.calls[names.index('public-entry-detach-target-group')][1]
        self.assertEqual(argv[-4:], ['--network-interface-id', 'eni-0123456789abcdef0', '--groups', OTHER])

    def test_an_already_absent_entry_applies_nothing(self):
        self.decoded = {'resource_changes': []}
        result = self.run_destroy()
        self.assertTrue(result['already_absent'])
        self.assertNotIn('public-entry-destroy-apply', self.calls)

    def test_private_zone_inventory_refuses_leftovers_and_incomplete_reads(self):
        for response in ({'HostedZones': [{'Name': 'iam.' + self.scope['domain'] + '.', 'Config': {'PrivateZone': True}}]},
                         {'IsTruncated': True, 'HostedZones': []}, {}):
            with self.subTest(response=response), patch.object(self.capacity, 'aws', return_value=response), \
                    patch.object(self.capacity, 'next_read_phase', return_value='read'), self.assertRaises(ValueError):
                self.capacity._require_no_private_entry_zones(self.commands, self.scope)

    def test_it_refuses_without_its_own_approval_or_in_another_environment(self):
        for change in ({'approved': False}, {'authorization_id': None}, {'public_entry_action': 'unpublish'}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'dedicated reviewed authorization'):
                self.run_destroy(review=dict(self.review, **change))
        with self.assertRaisesRegex(ValueError, 'dedicated reviewed authorization'):
            self.run_destroy(commands=SimpleNamespace(environment='another-environment'))
        self.assertNotIn('public-entry-destroy-apply', self.calls)

    def test_the_dispatcher_runs_it_only_as_a_cleanup_action(self):
        capacity = self.capacity
        commands = SimpleNamespace(environment=PUBLISHER)
        with patch.object(capacity, 'destroy_entry', return_value='done') as run:
            with self.assertRaisesRegex(ValueError, 'cleanup action'):
                capacity.capacity_stage('deploy', {'public_entry_action': 'destroy', 'public_entry_scope': {'environment': PUBLISHER}}, commands)
            run.assert_not_called()
            self.assertEqual(capacity.capacity_stage('cleanup', {'public_entry_action': 'destroy', 'public_entry_scope': {'environment': PUBLISHER}}, commands), 'done')


if __name__ == '__main__':
    unittest.main()

"""Environment naming, DNS and TLS come from sandbox-kit.config.json for every profile (D6)."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
import kit_environments
from kit_environments import check, environment, kit_configuration, load, operation_scope, reference

# Files that still carry the reference environment id as a literal. Until each reads the
# file, the reference entry must keep today's values; this list shrinks as they migrate.
LITERAL_AREAS = ('scripts/operations', '.github/workflows', 'terraform/bootstrap', 'terraform/checks/ami-package-baseline')
# Terraform gates that read the file through terraform/modules/kit-environments (D6).
GATED = ('terraform/modules/foundation-storage/main.tf', 'terraform/modules/external-release/main.tf',
         'terraform/modules/external-bootstrap/main.tf', 'terraform/modules/mosip-release/main.tf',
         'terraform/modules/mosip-applications/main.tf', 'terraform/modules/reference-platform/main.tf',
         'terraform/modules/observation/main.tf', 'terraform/checks/reference-platform/main.tf',
         'terraform/layers/platform/reference.tf', 'terraform/layers/mosip/applications.tf', 'terraform/layers/machines/main.tf')


class Environments(unittest.TestCase):
    def setUp(self):
        self.config = load()

    def test_actor_allowlist_validation(self):
        for value in ([], [123], [123, 456]):
            config = copy.deepcopy(self.config)
            config['github']['authorized_actor_ids'] = value
            self.assertFalse(check(config))
        for value in ([0], [True], [123, 123], ['123'], [[123]], '123'):
            config = copy.deepcopy(self.config)
            config['github']['authorized_actor_ids'] = value
            self.assertTrue(check(config))

    def test_configured_personal_vpn_expiry_is_bounded(self):
        for value in (None, 0, kit_environments.vpn_max_hours() + 1, True, '24'):
            config = copy.deepcopy(self.config)
            config['access']['personal_vpn_expiry_hours'] = value
            with self.subTest(value=value):
                self.assertTrue(any('personal_vpn_expiry_hours' in error for error in check(config)))
        config = copy.deepcopy(self.config)
        config['access']['personal_vpn_expiry_hours'] = 48
        self.assertEqual(check(config), [])

    def test_public_access_is_open_to_the_hackathon_profile_and_still_closed_to_others(self):
        config = copy.deepcopy(load())
        selection = {'applications': ['register-id', 'iam']}
        env = {'profile': 'hackathon', 'size': 'small', 'dns_records': True, 'public_access': dict(selection)}
        self.assertEqual([p for p in kit_environments.public_access_problems('h', env, 'Z123') if 'profile' in p or 'RDI' in p], [])
        env['profile'] = 'something-else'
        self.assertTrue(any('rdi-reference and hackathon' in p for p in kit_environments.public_access_problems('h', env, 'Z123')))

    def test_only_one_environment_may_select_public_access(self):
        config = copy.deepcopy(self.config)
        selection = {'applications': ['register-id', 'iam']}
        config['dns']['hosted_zone_id'] = 'Z0000000000000000'
        config['environments'] = {
            'first-entry': {'profile': 'rdi-reference', 'size': 'full', 'dns_records': True, 'public_access': dict(selection)},
            'second-entry': {'profile': 'rdi-reference', 'size': 'full', 'dns_records': True, 'public_access': dict(selection)}}
        self.assertTrue(any('at most one environment selects public access' in problem for problem in check(config)))
        config['environments']['second-entry']['public_access'] = {'applications': []}
        self.assertFalse(any('at most one environment selects public access' in problem for problem in check(config)))

    def test_checked_in_file_is_valid(self):
        self.assertEqual(check(self.config), [])

    def test_domains_hosts_and_tls_are_derived_from_the_suffix(self):
        env = environment('hackathon-small')
        self.assertEqual(env['domain'], 'hackathon-small.' + self.config['dns']['dns_suffix'])
        self.assertEqual(env['hosts']['esignet'], 'esignet.' + env['domain'])
        self.assertEqual(env['tls'], {'mode': 'provided', 'names': ['*.' + env['domain']], 'terminates_at': 'support host NGINX'})
        self.assertEqual((env['profile'], env['size']), ('hackathon', 'small'))
        self.assertIs(env['esignet']['captcha'], False)

    def test_reference_entry_still_matches_the_literals_left_in_shared_code(self):
        ref = reference()
        self.assertEqual((ref['id'], ref['domain'], ref['profile']), ('sandboxkit', 'sandboxkit.sandbox.fixture.invalid', 'rdi-reference'))
        listed = [path for area in LITERAL_AREAS for path in (KIT / area).rglob('*')
                  if path.is_file() and path.suffix in {'.py', '.tf', '.yml', '.sh'} and ref['id'] in path.read_text(errors='replace')]
        self.assertTrue(listed, 'no literal sites left: the reference entry may now change freely; drop this guard')

    def test_terraform_gates_read_the_file(self):
        ref = reference()
        for path in GATED:
            with self.subTest(path=path):
                source = (KIT / path).read_text()
                self.assertIn('module.kit.', source)
                code = [line for line in source.splitlines() if not line.lstrip().startswith(('#', 'error_message'))]
                for line in code:
                    self.assertNotIn('"%s"' % ref['id'], line)
                    self.assertNotIn(ref['domain'], line)

    def test_reference_compilers_read_the_file(self):
        from build_mosip_inputs import compile_mosip
        moved = copy.deepcopy(self.config)
        moved['dns']['dns_suffix'] = 'moved.example.invalid'
        config = {'profile': 'rdi-reference', 'environment': 'sandboxkit', 'domain': 'sandboxkit.sandbox.fixture.invalid',
                  'cluster_id': None, 'workload_values': {}, 'offline_fixture': True}
        with mock.patch.object(kit_environments, 'load', return_value=moved):
            with self.assertRaisesRegex(ValueError, 'Only the registered reference environment'):
                compile_mosip(config, {}, KIT / 'private/upstream-artifacts', {})

    def test_profile_configuration_comes_from_the_file(self):
        config = kit_configuration('hackathon-small', cluster_id='fixture', offline_fixture=True)
        self.assertEqual(config['domain'], environment('hackathon-small')['domain'])
        self.assertEqual(config['capabilities'], {'esignet': {'enabled': False}})      # opt-in: off as checked in
        turned_on = copy.deepcopy(self.config)
        turned_on['environments']['hackathon-small']['optional_groups']['esignet'] = True
        with mock.patch.object(kit_environments, 'load', return_value=turned_on):
            self.assertEqual(kit_configuration('hackathon-small', cluster_id='fixture', offline_fixture=True)['capabilities'], {'esignet': {'enabled': True}})
        with self.assertRaisesRegex(ValueError, 'reviewed private inputs'):
            kit_configuration('sandboxkit')
        with self.assertRaisesRegex(ValueError, 'not declared'):
            environment('nowhere')

    def test_operation_scope_uses_the_registered_environment_and_aws_identity(self):
        scope = operation_scope('hackathon-small')
        self.assertEqual(scope['profile'], 'hackathon')
        self.assertEqual(scope['size'], 'small')
        self.assertEqual(scope['role_arn'], 'arn:aws:iam::999900001111:role/sandboxkit-actions-env-hackathon-small')
        self.assertEqual(scope['bucket'], self.config['aws']['state_bucket'])
        self.assertEqual(scope['repository'], self.config['github']['repository'])
        with self.assertRaisesRegex(ValueError, 'not declared'):
            operation_scope('unregistered')

    def test_reference_scope_does_not_depend_on_an_unrelated_selection_entry(self):
        broken = copy.deepcopy(self.config)
        broken['environments']['hackathon-small']['size'] = 'unregistered-size'
        self.assertTrue(check(broken))
        self.assertEqual(operation_scope('sandboxkit', broken)['profile'], 'rdi-reference')
        with self.assertRaisesRegex(ValueError, 'Invalid sandbox-kit.config.json'):
            operation_scope('hackathon-small', broken)

    def test_dns_records_need_a_valid_hosted_zone(self):
        base = copy.deepcopy(self.config)
        base['dns'].pop('hosted_zone_id', None)
        base['environments']['hackathon-small'].pop('dns_records', None)
        base['environments']['sandboxkit'].pop('dns_records', None)
        base['environments']['sandboxkit'].pop('public_access', None)
        good = copy.deepcopy(base)
        good['dns']['hosted_zone_id'] = 'ZEXAMPLE12345'
        good['environments']['hackathon-small']['dns_records'] = True
        self.assertEqual(check(good), [])
        from kit_environments import dns_records
        owned = dns_records('hackathon-small', good)
        self.assertEqual(owned['zone_id'], 'ZEXAMPLE12345')
        self.assertEqual(owned['names'], {'hackathon-small.sandbox.fixture.invalid', '*.hackathon-small.sandbox.fixture.invalid'})
        self.assertIsNone(dns_records('sandboxkit', base))
        self.assertIsNone(dns_records('hackathon-small', base))
        self.assertEqual(dns_records('hackathon-small', self.config)['zone_id'], self.config['dns']['hosted_zone_id'])
        for label, change in (('records without a zone', lambda c: c['dns'].pop('hosted_zone_id')),
                              ('bad zone', lambda c: c['dns'].update(hosted_zone_id='zone-1')),
                              ('non-boolean flag', lambda c: c['environments']['hackathon-small'].update(dns_records='yes')),
                              ('unknown dns key', lambda c: c['dns'].update(ttl=60))):
            broken = copy.deepcopy(good)
            change(broken)
            with self.subTest(label):
                self.assertTrue(check(broken))

    def test_dns_record_names_follow_the_profile(self):
        from kit_environments import dns_record_names, dns_records
        self.assertEqual(dns_record_names('x', 'hackathon', 'x.example.org'),
                         ['x.example.org', '*.x.example.org'])
        self.assertEqual(dns_record_names('x', 'rdi-reference', 'x.example.org'),
                         ['x.example.org', '*.x.example.org', 'iam-observ.x.example.org', 'rancher.x.example.org'])
        config = copy.deepcopy(self.config)
        config['dns']['hosted_zone_id'] = 'ZEXAMPLE12345'
        config['environments']['sandboxkit']['dns_records'] = True
        self.assertEqual(dns_records('sandboxkit', config)['names'],
                         {'sandboxkit.sandbox.fixture.invalid', '*.sandboxkit.sandbox.fixture.invalid',
                          'iam-observ.sandboxkit.sandbox.fixture.invalid', 'rancher.sandboxkit.sandbox.fixture.invalid'})
        self.assertEqual(check(config), [])

    def test_invalid_entries_are_rejected(self):
        cases = []
        broken = copy.deepcopy(self.config); broken['environments']['Bad_Name'] = broken['environments']['hackathon-small']; cases.append(('invalid environment id', broken))
        broken = copy.deepcopy(self.config); broken['environments']['hackathon-small']['profile'] = 'nope'; cases.append(('unknown profile', broken))
        broken = copy.deepcopy(self.config); broken['environments']['hackathon-small']['size'] = 'large'; cases.append(('not a registered size', broken))
        broken = copy.deepcopy(self.config); broken['environments']['hackathon-small']['tls']['mode'] = 'acme'; cases.append(('tls.mode', broken))
        broken = copy.deepcopy(self.config); broken['environments']['hackathon-small']['esignet']['captcha'] = 'no'; cases.append(('boolean captcha', broken))
        broken = copy.deepcopy(self.config); broken['environments']['second-ref'] = broken['environments']['sandboxkit']; cases.append(('at most one rdi-reference', broken))
        broken = copy.deepcopy(self.config); broken['environments']['hackathon-small']['password'] = 'x'; cases.append(('profile, size, tls and esignet only', broken))
        for expected, config in cases:
            with self.subTest(expected=expected):
                self.assertTrue(any(expected in p for p in check(config)), check(config))

    def test_file_holds_no_secret_like_fields(self):
        def keys(node):
            if isinstance(node, dict):
                for key, value in node.items():
                    yield key.lower()
                    yield from keys(value)
        for key in keys(self.config):
            if key in ('private_probe_ip', 'private_subnet_cidrs'):  # addresses inside the private network, not private keys
                continue
            for word in ('password', 'secret', 'token', 'private', 'key'):
                self.assertNotIn(word, key)


if __name__ == '__main__':
    unittest.main()

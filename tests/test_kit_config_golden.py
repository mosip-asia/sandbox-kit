"""Golden checks for config-derived values (single fork configuration plan, step 2).

The baseline file was captured from the checked-in config before consolidation began. Derived
inputs must stay byte-for-byte equal to it, and identifier derivation must keep the exact names
the guards, state layout and IAM bootstrap use. A different fork config must derive different names.
"""
import copy
import json
from pathlib import Path
import re
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
import kit_environments as ke
import kit_machines as km

BASELINE = KIT / 'tests/golden/kit-config-baseline.json'
SYNTHETIC_CONFIG = KIT / 'tests/fixtures/synthetic-kit-config.json'


def derived(config):
    out = {'environments': {}, 'capacity': km.capacity(config)}
    for env_id in config['environments']:
        out['environments'][env_id] = {
            'environment': ke.environment(env_id, config),
            'operation_scope': ke.operation_scope(env_id, config),
            'machines_tfvars': km.contract_configuration(env_id, config)}
    return out


def different_fork(config):
    """Same shape, different account, region-shaped values, repository, domain and environment ids."""
    fork = copy.deepcopy(config)
    fork['aws'] = {'account_id': '111122223333', 'region': 'eu-west-1', 'state_bucket': 'other-fork-tfstate-111122223333'}
    fork['compute'] = {'ami_id': 'ami-0123456789abcdef0'}
    fork['network']['availability_zones'] = ['eu-west-1a', 'eu-west-1b']
    fork['github'] = {'repository': 'other-org/other-kit'}
    fork['dns'] = {'dns_suffix': 'labs.example.invalid'}
    fork['shared_base']['id'] = 'otherbase'
    # A fork has its own hosted zone, so it declares neither the zone nor DNS records of this repository's account.
    fork['environments'] = {'acme-ref' if e['profile'] == 'rdi-reference' else 'acme-hack': {k: v for k, v in e.items() if k != 'dns_records'}
                            for e in config['environments'].values()}
    return fork


def private_config():
    """The synthetic configuration without its public selection: the captured defaults are the private-only ones."""
    config = ke.load(SYNTHETIC_CONFIG)
    for environment in config['environments'].values():
        environment.pop('public_access', None)
    return config


class Golden(unittest.TestCase):
    def setUp(self):
        self.config = private_config()

    def test_derived_inputs_match_the_captured_baseline(self):
        baseline = json.loads(BASELINE.read_text())
        baseline.pop('note')
        self.assertEqual(derived(self.config), baseline)
        # Byte-level: the machines inputs serialise exactly as the generator writes them.
        for env_id, row in baseline['environments'].items():
            text = json.dumps({'configuration': km.contract_configuration(env_id, self.config)}, indent=2, sort_keys=True) + '\n'
            self.assertEqual(text, json.dumps({'configuration': row['machines_tfvars']}, indent=2, sort_keys=True) + '\n')

    def test_registered_identifiers_are_exact(self):
        ref = ke.identifiers('sandboxkit', self.config)
        self.assertEqual(ref['guard_key'], 'guards/environments/sandboxkit.lock')
        self.assertEqual(ref['state_prefix'], 'environments/sandboxkit')
        self.assertEqual(ref['label'], 'sandboxkit-sandbox-kit')
        self.assertEqual(ref['role_name'], 'sandboxkit-actions-env-sandboxkit')
        self.assertEqual(ref['role_arn'], 'arn:aws:iam::999900001111:role/sandboxkit-actions-env-sandboxkit')
        self.assertEqual(ref['identity_tags'], {'KitEnvironment': 'sandboxkit', 'created-by-sandbox-kit': 'true',
                                                'sandbox-kit-environment': 'sandboxkit-sandbox-kit'})
        hack = ke.identifiers('hackathon-small', self.config)
        self.assertEqual(hack['guard_key'], 'guards/environments/hackathon-small.lock')
        self.assertEqual(hack['label'], 'hackathon-small-sandbox-kit')
        self.assertEqual(hack['role_name'], 'sandboxkit-actions-env-hackathon-small')
        self.assertEqual(ref['shared'], {'id': 'sandboxkit', 'guard_key': 'guards/shared/sandboxkit.lock',
                                         'state_prefix': 'shared/sandboxkit/base', 'role_name': 'sandboxkit-actions-shared-sandboxkit',
                                         'access_host_name_tag': 'sandboxkit-sandboxkit-wireguard'})
        self.assertEqual(ref['foundation_hosts'], {'main': 'sandboxkit-main-1', 'support': 'sandboxkit-support-1'})

    def test_identifiers_agree_with_bootstrap_and_guard_sources(self):
        bootstrap = (KIT / 'terraform/bootstrap/main.tf').read_text()
        self.assertIn('name       = "%s-${each.key}"' % ke.ROLE_PREFIX, bootstrap)
        self.assertIn('"env-${id}"', bootstrap)
        self.assertIn('guard_key    = "guards/environments/${id}.lock"', bootstrap)
        self.assertIn('state_prefix = "environments/${id}"', bootstrap)
        self.assertIn('"shared-${var.shared_base_id}"', bootstrap)
        self.assertIn('"guards/shared/${var.shared_base_id}.lock"', bootstrap)

    def test_guard_and_session_modules_hold_no_fork_literals(self):
        # Product constants allowed here: the guard temp-directory prefix (cosmetic, never an identity).
        allowed = {'sandboxkit-guard-'}
        for name in ('with_guard.py', 'destroy_guard.py', 'aws_session.py', 'guard_reconcile.py'):
            text = (KIT / 'scripts/operations' / name).read_text()
            for literal in ('999900001111', 'ap-south-1', 'fixture-profile', 'fixture.invalid', 'mosip-asia', 'sandboxkit'):
                for line in text.splitlines():
                    if literal in line and not any(a in line for a in allowed):
                        self.fail('%s still carries %r: %s' % (name, literal, line.strip()))

    def test_unregistered_environment_has_no_identifiers(self):
        with self.assertRaisesRegex(ValueError, 'not declared'):
            ke.identifiers('nowhere', self.config)

    def test_different_fork_derives_its_own_names_everywhere(self):
        fork = different_fork(self.config)
        self.assertEqual(ke.check(fork), [])
        original_literals = ('999900001111', 'ap-south-1', 'fixture-profile', 'fixture.invalid', 'mosip-asia', 'hackathon-small')
        for env_id in fork['environments']:
            ids = ke.identifiers(env_id, fork)
            rows = derived(fork)['environments'][env_id]
            text = json.dumps([ids, rows])
            for literal in original_literals:
                self.assertNotIn(literal, text, literal)
            self.assertIn('arn:aws:iam::111122223333:role/%s-env-%s' % (ke.ROLE_PREFIX, env_id), text)
            self.assertEqual(ids['guard_key'], 'guards/environments/%s.lock' % env_id)
            self.assertEqual(rows['operation_scope']['repository'], 'other-org/other-kit')
            self.assertEqual(rows['environment']['domain'], env_id + '.labs.example.invalid')
            self.assertEqual(rows['machines_tfvars']['shared_base_id'], 'otherbase')
        # Only the fixed product role prefix may keep the original base name.
        self.assertIsNone(re.search('sandboxkit-sandbox-kit', json.dumps(derived(fork))))


class Defaults(unittest.TestCase):
    MINIMAL = {
        'schema_version': 1,
        'dns': {'dns_suffix': 'sandbox.fixture.invalid'},
        'aws': {'account_id': '999900001111', 'region': 'ap-south-1', 'profile': 'fixture-profile'},
        'compute': {'ami_id': 'ami-00000000000000001'},
        'github': {'repository': 'mosip-asia/sandbox-kit'},
        'capacity': {'vcpu_quota': 96},
        'environments': {
            # mosip_captcha is omitted on purpose: its default (off) must equal the explicit false the checked-in file states.
            'sandboxkit': {'profile': 'rdi-reference', 'size': 'full', 'esignet': {'captcha': False}, 'optional_groups': {'esignet': False},
                           'tags': {'Purpose': 'student-reference'}},
            'hackathon-small': {'profile': 'hackathon', 'size': 'small', 'optional_groups': {'otp': True, 'esignet': False},
                                'tags': {'Purpose': 'hackathon-training'}}}}

    def test_minimal_config_is_valid_and_derives_the_checked_in_values(self):
        full = private_config()
        self.assertEqual(ke.check(self.MINIMAL), [])
        minimal = ke.with_defaults(self.MINIMAL)
        self.assertEqual(minimal['aws']['state_bucket'], full['aws']['state_bucket'])
        self.assertEqual(minimal['shared_base'], full['shared_base'])
        for env_id in full['environments']:
            self.assertEqual(ke.environment(env_id, minimal), ke.environment(env_id, full) | {'status': ''})
            self.assertEqual(ke.operation_scope(env_id, minimal), ke.operation_scope(env_id, full))
            self.assertEqual(km.contract_configuration(env_id, minimal), km.contract_configuration(env_id, full))

    def test_explicit_values_always_win_and_defaults_are_idempotent(self):
        explicit = copy.deepcopy(self.MINIMAL)
        explicit['aws']['state_bucket'] = 'custom-bucket-name'
        explicit['shared_base'] = {'id': 'mybase', 'vms': {}}
        explicit['environments']['hackathon-small']['esignet'] = {'captcha': True}
        filled = ke.with_defaults(explicit)
        self.assertEqual(filled['aws']['state_bucket'], 'custom-bucket-name')
        self.assertEqual(filled['shared_base'], {'id': 'mybase', 'vms': {}})
        self.assertIs(filled['environments']['hackathon-small']['esignet']['captcha'], True)
        self.assertEqual(ke.with_defaults(filled), filled)
        self.assertNotIn('state_bucket', self.MINIMAL['aws'])  # the input is never mutated

    def test_ami_is_regional_and_never_reused_in_another_region(self):
        config = copy.deepcopy(self.MINIMAL)
        config.pop('compute', None)
        self.assertEqual(ke.with_defaults(config)['compute']['ami_id'], ke.DEFAULT_AMI_ID)  # defaulted for ap-south-1 only
        other = copy.deepcopy(self.MINIMAL)
        other['aws'] = {'account_id': '111122223333', 'region': 'eu-west-1'}
        other.pop('compute', None)
        self.assertNotIn('compute', ke.with_defaults(other))
        self.assertTrue(any('compute.ami_id is required' in p for p in ke.check(other)))
        other['compute'] = {'ami_id': ke.DEFAULT_AMI_ID}
        self.assertTrue(any('belongs to ap-south-1' in p for p in ke.check(other)))
        other['compute'] = {'ami_id': 'ami-0123456789abcdef0'}
        self.assertEqual(ke.check(other), [])
        other['compute'] = {'ami_id': 'not-an-ami'}
        self.assertTrue(ke.check(other))

    def test_identity_and_quota_have_no_default(self):
        for path in (('aws', 'account_id'), ('aws', 'region'), ('github',), ('dns',), ('capacity',)):
            broken = copy.deepcopy(self.MINIMAL)
            node = broken
            for key in path[:-1]:
                node = node[key]
            del node[path[-1]]
            with self.subTest(missing='.'.join(path)):
                self.assertTrue(ke.check(broken))
        for field in ('profile', 'size'):
            broken = copy.deepcopy(self.MINIMAL)
            del broken['environments']['sandboxkit'][field]
            with self.subTest(missing=field):
                self.assertTrue(any('needs profile, size' in p for p in ke.check(broken)))


if __name__ == '__main__':
    unittest.main()

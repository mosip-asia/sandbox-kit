"""Selection profiles are registered consistently; the hackathon selection is complete and free of environment literals."""
import copy
import json
import re
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from profile_selection import (check, dsf_releases, for_environment, kept, kept_names, load, module_components, profile_path,
                               reference_copies, registry, selection_profiles)

# Plan D.1 (hackathon-profile-plan.md), MOSIP and job rows owned by the profile module,
# less captcha (removed 11 November 2026; recorded in the selection's plan_changes).
PLAN_D1_MODULE = {'config-server', 'artifactory', 'keymanager', 'authmanager', 'auditmanager', 'masterdata',
                  'idgenerator', 'websub-consolidator', 'websub', 'biosdk-service', 'datashare', 'pms-partner',
                  'pms-policy', 'credential', 'credentialrequest', 'identity', 'vid', 'ida-auth', 'ida-internal',
                  'mosip-file-server', 'kernel-keygen', 'ida-keygen', 'idrepo-saltgen', 'masterdata-loader',
                  'partner-onboarder'}
PLAN_D1_ESIGNET = {'artifactory-1202', 'esignet', 'oidc-ui', 'esignet-redis', 'softhsm-esignet',
                   'postgres-init-esignet', 'esignet-keycloak-init', 'esignet-partner-onboarder'}
PLAN_D1_EXTERNAL = {'postgresql', 'postgres-init', 'keycloak', 'keycloak-init', 'softhsm-kernel', 'softhsm-ida',
                    'minio', 'kafka'}
OTP = {'otpmanager', 'notifier', 'ida-otp', 'mock-smtp'}


class Selection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = profile_path('hackathon', 'selection').read_text()
        cls.selection = json.loads(cls.raw)
        cls.dsf = dsf_releases()
        cls.copies = reference_copies()

    def problems(self, selection):
        return check(selection, self.dsf, self.copies, raw=json.dumps(selection))

    def test_checked_in_selection_is_valid_against_the_pinned_infra_set(self):
        self.assertEqual(check(self.selection, self.dsf, self.copies, raw=self.raw), [])

    def test_module_esignet_and_external_sets_equal_plan_d1(self):
        self.assertEqual({c['name'] for c in module_components(self.selection)}, PLAN_D1_MODULE)
        self.assertEqual({c['name'] for c in self.selection['components'] if c['layer'] == 'esignet'}, PLAN_D1_ESIGNET)
        self.assertEqual(kept_names(self.selection, 'esignet'), set())
        self.assertTrue(PLAN_D1_EXTERNAL <= kept_names(self.selection, 'external'))
        self.assertEqual(kept_names(self.selection) & OTP, set())

    def test_esignet_is_opt_in_per_environment(self):
        self.assertFalse(self.selection['optional_groups']['esignet']['enabled'])
        config = json.loads((KIT / 'sandbox-kit.config.json').read_text())
        env = config['environments']['hackathon-small']
        default = for_environment(env, self.selection)
        self.assertFalse(kept_names(default, 'esignet'))
        opted_in = for_environment(dict(env, optional_groups=dict(env['optional_groups'], esignet=True)), self.selection)
        self.assertEqual(kept_names(opted_in, 'esignet'), PLAN_D1_ESIGNET)
        self.assertEqual(self.problems(opted_in), [])

    def test_otp_group_is_off_by_default_and_adds_exactly_four_components(self):
        self.assertIs(self.selection['optional_groups']['otp']['enabled'], False)
        on = copy.deepcopy(self.selection)
        on['optional_groups']['otp']['enabled'] = True
        self.assertEqual(kept_names(on) - kept_names(self.selection), OTP)
        self.assertEqual(self.problems(on), [])

    def test_every_pinned_release_is_accounted_for_once(self):
        mosip = {c['name'] for c in self.selection['components'] if c['layer'] == 'mosip'}
        self.assertEqual(len(self.dsf), 68)
        self.assertEqual(set(self.dsf), (mosip | set(self.selection['excluded'])) & set(self.dsf))
        self.assertEqual(mosip & set(self.selection['excluded']), set())

    def test_one_kafka_broker_sets_every_replication_factor_to_one(self):
        kafka = self.selection['external_values']['kafka']
        for key in ['replicaCount', 'zookeeper.replicaCount', 'defaultReplicationFactor',
                    'offsetsTopicReplicationFactor', 'transactionStateLogReplicationFactor']:
            self.assertEqual(kafka[key], '1', key)
        upstream = (KIT / 'terraform/upstream/infra-external/Helmsman/dsf/mosip-platform-java21/external-dsf.yaml').read_text()
        for key in ['defaultReplicationFactor', 'offsetsTopicReplicationFactor', 'transactionStateLogReplicationFactor', 'replicaCount']:
            self.assertIn('      %s: "' % key, upstream, 'upstream Kafka key renamed: ' + key)

    def test_keygen_and_salt_initializers_gate_their_consumers(self):
        edges = {(c['name'], e['component']): e['wait'] for c in kept(self.selection) for e in c.get('after', [])}
        self.assertEqual(edges[('keymanager', 'kernel-keygen')], 'job_complete')
        self.assertEqual(edges[('ida-auth', 'ida-keygen')], 'job_complete')
        self.assertEqual(edges[('ida-internal', 'ida-keygen')], 'job_complete')
        self.assertEqual(edges[('identity', 'idrepo-saltgen')], 'job_complete')
        self.assertEqual(edges[('mosip-file-server', 'partner-onboarder')], 'job_complete')

    def test_onboarder_keeps_only_the_ida_module_and_matches_the_pinned_module_order(self):
        modules = self.selection['onboarder_modules']
        self.assertEqual([name for name, on in modules.items() if on], ['ida'])
        sets = self.dsf['partner-onboarder']['set']
        pinned = [sets['onboarding.modules[%d].name' % i] for i in range(len(modules))]
        self.assertEqual(pinned, list(modules))

    def test_captcha_removal_is_recorded_with_evidence(self):
        change = next(c for c in self.selection['plan_changes'] if c['change'].startswith('captcha'))
        self.assertTrue(change['why'] and len(change['evidence']) >= 3)
        self.assertIn('captcha', self.selection['excluded'])
        self.assertNotIn('captcha', kept_names(self.selection))
        # The Secret config-server reads stays: it comes from the external bootstrap.
        self.assertIn('Secret/captcha/mosip-captcha', self.selection['copies']['config-server'])
        self.assertEqual(self.selection['producers']['Secret/captcha/mosip-captcha'], 'external-bootstrap')

    def test_pms_starts_after_the_esignet_iam_phase(self):
        phases = [p['name'] for p in self.selection['phases']]
        self.assertLess(phases.index('iam'), phases.index('mosip'))
        for name in ('pms-partner', 'pms-policy'):
            row = next(c for c in self.selection['components'] if c['name'] == name)
            self.assertIn('iam', [p['phase'] for p in row['precondition_phases']])

    def test_literal_validation_uses_the_selected_fork_and_handles_bad_config(self):
        fork = {'environments': {'other-environment': {}}, 'dns': {'dns_suffix': 'other.example.invalid'},
                'aws': {'region': 'eu-west-1'}}
        selection = copy.deepcopy(self.selection)
        selection['config_overrides']['x'] = {'value': 'https://api.other.example.invalid'}
        self.assertTrue(any('domain' in problem for problem in check(selection, config=fork)))
        self.assertIn('registered configuration is unavailable or invalid', check(self.selection, config={'dns': None}))
        short = {'environments': {'id': {}}, 'dns': {'dns_suffix': 'another.example.invalid'}, 'aws': {'region': 'eu-west-1'}}
        self.assertFalse(any('environment id' in problem for problem in check(self.selection, config=short)))
        altered = copy.deepcopy(self.selection)
        altered['status'] += ' id '
        self.assertTrue(any('environment id' in problem for problem in check(altered, config=short)))
        self.assertIn('registered configuration is unavailable or invalid', check(self.selection, config={'environments': {}, 'dns': {}, 'aws': {}}))
        malformed = copy.deepcopy(short)
        malformed['aws']['region'] = 1
        self.assertIn('registered configuration is unavailable or invalid', check(self.selection, config=malformed))
        malformed = copy.deepcopy(short)
        malformed['environments']['id']['dns_suffix'] = 7
        self.assertIn('registered configuration is unavailable or invalid', check(self.selection, config=malformed))

    def test_rejects_literals_unknown_edges_invented_copies_and_missing_exclusions(self):
        cases = []
        broken = copy.deepcopy(self.selection); broken['status'] += ' sandboxkit'; cases.append(('environment id', broken))
        broken = copy.deepcopy(self.selection); broken['config_overrides']['x'] = {'value': 'https://api.' + json.loads((KIT / 'sandbox-kit.config.json').read_text())['dns']['dns_suffix']}; cases.append(('domain', broken))
        broken = copy.deepcopy(self.selection); broken['sources']['plan'] += ' 123456789012'; cases.append(('AWS account id', broken))
        broken = copy.deepcopy(self.selection)
        next(c for c in broken['components'] if c['name'] == 'keymanager')['after'].append({'component': 'nope', 'wait': 'ready', 'why': 'x'})
        cases.append(('unknown component', broken))
        broken = copy.deepcopy(self.selection)
        next(c for c in broken['components'] if c['name'] == 'identity')['after'].append({'component': 'keymanager', 'wait': 'job_complete', 'why': 'x'})
        cases.append(('not an initializer', broken))
        broken = copy.deepcopy(self.selection); broken['copies']['ida'].append('Secret/postgres/db-common-secrets'); cases.append(('not a reference module copy', broken))
        broken = copy.deepcopy(self.selection); del broken['excluded']['regproc-group3']; cases.append(('neither selected nor excluded', broken))
        broken = copy.deepcopy(self.selection); broken['onboarder_modules']['ida'] = False; cases.append(('ida module', broken))
        broken = copy.deepcopy(self.selection)
        next(c for c in broken['components'] if c['name'] == 'keymanager')['after'].append({'component': 'otpmanager', 'wait': 'ready', 'why': 'x'})
        cases.append(('outside its group', broken))
        for expected, selection in cases:
            with self.subTest(expected=expected):
                found = self.problems(selection)
                self.assertTrue(any(expected in problem for problem in found), found)

    def test_loader_reads_the_checked_in_file(self):
        self.assertEqual(load('hackathon'), self.selection)
        with self.assertRaisesRegex(ValueError, 'Unknown selection profile'):
            load('rdi-reference')


class Registry(unittest.TestCase):
    def test_every_selection_profile_is_valid(self):
        dsf, copies = dsf_releases(), reference_copies()
        for profile in selection_profiles():
            with self.subTest(profile=profile):
                raw = profile_path(profile, 'selection').read_text()
                self.assertEqual(check(json.loads(raw), dsf, copies, raw=raw), [])

    def test_the_supported_size_names_are_the_registry_and_every_registered_environment_uses_one(self):
        import copy
        import kit_environments as ke
        names = registry()['size_names']
        self.assertEqual(names, ['nano', 'small', 'full'])
        config = ke.load()
        for env_id, env in config['environments'].items():
            with self.subTest(environment=env_id):
                self.assertIn(env['size'], names)
        self.assertEqual(ke.check(config), [])
        bad = copy.deepcopy(config)
        first = next(iter(bad['environments']))
        bad['environments'][first]['size'] = 'huge'
        self.assertTrue(any('is not a registered size' in problem for problem in ke.check(bad)))

    def test_environment_contract_accepts_exactly_the_registry(self):
        contract = (KIT / 'terraform/modules/environment-contract/main.tf').read_text()
        self.assertIn('contains(keys(jsondecode(file("${path.module}/../../profiles/profiles.json")).profiles), var.configuration.profile)', contract)
        self.assertIsNone(re.search(r'contains\(\[[^]]*\], var\.configuration\.profile\)', contract), 'no second, literal profile list')


if __name__ == '__main__':
    unittest.main()

"""MOSIP pre-registration CAPTCHA is an explicit, disabled-by-default setting that is honoured end to end.

Off: no key is needed or read, the mosip-captcha Secret carries explicitly empty values (a stated absence, not a placeholder), and
config-server keeps its pre-registration CAPTCHA override on so the service skips the check. On: the owner's real pair is required,
the override is turned off so the upstream default (`true`) applies, and a placeholder is refused."""
import copy
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import kit_environments as ke

REFERENCE = ke.reference()['id']
import esignet_contract as ec
import build_external_bootstrap as eb

CACHE = KIT / 'private/upstream-artifacts'
OVERRIDE = 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_MOSIP_PREREGISTRATION_CAPTCHA_ENABLE_OVERRIDE'


def config_with(**changes):
    config = ke.load()
    config['environments'][REFERENCE].update(changes)
    return config


class Configuration(unittest.TestCase):
    def test_the_shipped_reference_environment_states_every_off_setting_explicitly(self):
        raw = json.loads((KIT / 'sandbox-kit.config.json').read_text())['environments'][REFERENCE]
        self.assertEqual((raw['esignet'], raw['mosip_captcha'], raw['optional_groups']), ({'captcha': False}, False, {'esignet': False}))
        self.assertEqual(ke.check(ke.load()), [])

    def test_defaults_and_validation_agree_that_off_is_the_default(self):
        bare = ke.with_defaults({'environments': {'x': {}}})['environments']['x']
        self.assertEqual((bare['esignet'], bare['mosip_captcha']), ({'captcha': False}, False))
        for name, row in ke.load()['environments'].items():
            self.assertIs(ke.environment(name)['mosip_captcha'], False, name)
            self.assertIs(ke.environment(name)['esignet']['captcha'], False, name)

    def test_on_is_accepted_for_the_reference_profile_only_and_must_be_a_boolean(self):
        self.assertEqual(ke.check(config_with(mosip_captcha=True)), [])
        for bad in ('yes', 1, None, {'enabled': True}):
            self.assertTrue(any('boolean' in p for p in ke.check(config_with(mosip_captcha=bad))), bad)
        selection = ke.load()
        selection['environments']['hackathon-small']['mosip_captcha'] = True
        self.assertTrue(any('reference profile only' in p for p in ke.check(selection)))

    def test_eSignet_cannot_be_switched_on_for_the_reference_chain_and_unknown_groups_are_refused(self):
        self.assertEqual(ke.check(config_with(optional_groups={'esignet': False})), [])
        for groups in ({'esignet': True}, {'otp': False}, {'esignet': 'no'}, {'esignet': False, 'otp': False}):
            self.assertTrue(any('optional_groups' in p for p in ke.check(config_with(optional_groups=groups))), groups)

    def test_the_reference_compile_configuration_follows_the_declared_setting(self):
        for declared in (False, True):
            configuration = ke.reference_kit_configuration(REFERENCE, config=config_with(mosip_captcha=declared))
            self.assertEqual(configuration['capabilities'], {'esignet': {'enabled': False}, 'mosip_captcha': {'enabled': declared}})
            self.assertIs(ec.mosip_captcha(configuration), declared)
            self.assertFalse(ec.capability(configuration))                           # the setting never switches eSignet on

    def test_the_capability_contract_validates_the_setting_and_defaults_it_off(self):
        self.assertIs(ec.mosip_captcha({}), False)
        self.assertFalse(ec.declares_mosip_captcha({'capabilities': {'esignet': {'enabled': False}}}))
        self.assertTrue(ec.declares_mosip_captcha({'capabilities': {'mosip_captcha': {'enabled': False}}}))
        for bad in ({'mosip_captcha': {'enabled': 'yes'}}, {'mosip_captcha': {}}, {'mosip_captcha': {'enabled': True, 'x': 1}}, {'other': {}}):
            with self.assertRaises(ValueError):
                ec.capability({'capabilities': bad})


class BootstrapSecret(unittest.TestCase):
    def credentials(self, value):
        return {'minio_root_user': 'minio', 'minio_root_password': 'm' * 40, 's3_pretext_value': '',
                'captcha': {key: value(key) for key in eb.CAPTCHA_KEYS}}

    def secret(self, objects):
        return next(o for o in objects if o['kind'] == 'Secret' and o['metadata']['name'] == 'mosip-captcha')

    def test_off_writes_all_six_keys_as_explicit_empty_values_and_refuses_anything_else(self):
        glob = {'installation-domain': ke.reference()['domain']}
        data = self.secret(eb.resources(self.credentials(lambda k: ''), glob, False))['data']
        self.assertEqual(set(data), set(eb.CAPTCHA_KEYS))
        self.assertEqual(set(data.values()), {''})                                    # base64 of nothing: a stated absence
        for value in (lambda k: 'placeholder', lambda k: 'x' if k.startswith('prereg') else ''):
            with self.assertRaisesRegex(ValueError, 'explicitly empty'):
                eb.resources(self.credentials(value), glob, False)

    def test_on_needs_every_key_and_refuses_an_empty_one(self):
        glob = {'installation-domain': ke.reference()['domain']}
        eb.resources(self.credentials(lambda k: 'owner-' + k), glob, True)
        for value in (lambda k: '', lambda k: '' if k.startswith('admin') else 'v'):
            with self.assertRaisesRegex(ValueError, 'must be supplied'):
                eb.resources(self.credentials(value), glob, True)

    def test_the_state_must_be_stated_and_values_must_be_text(self):
        glob = {'installation-domain': ke.reference()['domain']}
        for state in (None, 'off', 0):
            with self.assertRaisesRegex(ValueError, 'explicit'):
                eb.resources(self.credentials(lambda k: ''), glob, state)
        with self.assertRaises(ValueError):
            eb.resources(self.credentials(lambda k: None), glob, False)


@unittest.skipUnless(CACHE.is_dir(), 'the locked chart cache is not present in this checkout')
class ConfigServerValues(unittest.TestCase):
    """Compiled from the pinned chart and the pinned upstream util values, exactly as the reference MOSIP review does."""

    def compile(self, capabilities):
        import build_mosip_inputs as b
        from build_kit_values import compile_inputs
        lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        files = b.sources()
        reference = b.selection()['config-server']
        values = b.yaml(files[reference['valuesFile'].replace('$WORKDIR/', 'Helmsman/')])
        _, path = b.package(lock, CACHE, 'config-server')
        configuration = ke.reference_kit_configuration(REFERENCE)
        configuration['capabilities'] = capabilities
        return compile_inputs(configuration, 'config-server', values, reference.get('set', {}), path, lock), values

    def entries(self, values):
        return [e for key in ('envVariables', 'extraEnvVars') for e in values.get(key, []) if e.get('name') == OVERRIDE]

    def test_off_keeps_the_override_on_and_on_turns_it_off_so_the_upstream_default_applies(self):
        (off, _, off_changes), _ = self.compile({'esignet': {'enabled': False}, 'mosip_captcha': {'enabled': False}})
        (on, _, on_changes), _ = self.compile({'esignet': {'enabled': False}, 'mosip_captcha': {'enabled': True}})
        (off_entry,), (on_entry,) = self.entries(off), self.entries(on)
        self.assertEqual((off_entry['enabled'], off_entry['value']), (True, 'false'))   # captcha.enable.override=false: the service skips it
        self.assertIs(on_entry['enabled'], False)                                       # property falls back to its upstream default, true
        self.assertIn('mosip_prereg_captcha_disabled', off_changes)
        self.assertIn('mosip_prereg_captcha_enabled', on_changes)

    def test_a_configuration_that_does_not_declare_the_setting_leaves_the_override_untouched(self):
        (values, _, changes), source = self.compile({'esignet': {'enabled': False}})
        self.assertFalse([c for c in changes if 'captcha' in c])
        (upstream,) = self.entries(source)
        (entry,) = self.entries(values)
        self.assertEqual((entry['enabled'], entry['value']), (upstream['enabled'], upstream['value']))

    def test_a_missing_or_duplicated_override_is_a_changed_pin_and_refused(self):
        import build_mosip_inputs as b
        from build_kit_values import compile_inputs
        lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        reference = b.selection()['config-server']
        _, path = b.package(lock, CACHE, 'config-server')
        _, source = self.compile({'esignet': {'enabled': False}, 'mosip_captcha': {'enabled': False}})
        configuration = ke.reference_kit_configuration(REFERENCE)
        gone = copy.deepcopy(source)
        gone['extraEnvVars'] = [e for e in gone['extraEnvVars'] if e['name'] != OVERRIDE]
        doubled = copy.deepcopy(source)
        doubled['extraEnvVars'] = doubled['extraEnvVars'] + [dict(e) for e in doubled['extraEnvVars'] if e['name'] == OVERRIDE]
        for values in (gone, doubled):
            with self.assertRaisesRegex(ValueError, 'captcha override'):
                compile_inputs(configuration, 'config-server', values, reference.get('set', {}), path, lock)

    def test_every_captcha_secret_key_the_charts_read_exists_in_the_bootstrap_secret(self):
        """Config-server and the captcha service read mosip-captcha through non-optional secretKeyRefs, so the Secret must carry
        each key they name even while CAPTCHA is off (that is why the keys are written empty, not omitted)."""
        (values, _, _), _ = self.compile({'esignet': {'enabled': False}, 'mosip_captcha': {'enabled': False}})
        wanted = {e['valueFrom']['secretKeyRef']['key'] for key in ('envVariables', 'extraEnvVars') for e in values.get(key, [])
                  if e.get('enabled') and 'secretKeyRef' in e.get('valueFrom', {}) and e['valueFrom']['secretKeyRef']['name'] == 'mosip-captcha'}
        self.assertEqual(wanted, {'prereg-captcha-site-key', 'prereg-captcha-secret-key', 'resident-captcha-site-key', 'resident-captcha-secret-key'})
        self.assertLessEqual(wanted, set(eb.CAPTCHA_KEYS))


class WorkflowConditions(unittest.TestCase):
    def test_the_owner_secrets_are_optional_inputs_everywhere_so_off_never_needs_them(self):
        text = (KIT / '.github/workflows/sandbox-kit-chain-preflight.yml').read_text()
        for name in ('MOSIP_CAPTCHA_SITE_KEY', 'MOSIP_CAPTCHA_SECRET_KEY', 'ESIGNET_CAPTCHA_SITE_KEY', 'ESIGNET_CAPTCHA_SECRET_KEY'):
            block = text.split(name + ':\n', 1)[1].split('\n', 1)[0]
            self.assertIn('required: false', block, name)
        review = (KIT / '.github/workflows/sandbox-kit-chain-cluster-review.yml').read_text()
        step = review.split('- name: Build the review from stored inputs, bind it to the live cluster and seal it', 1)[1].split('shell: bash', 1)[0]
        self.assertNotIn('if:', step)                                                  # the step runs either way; the script decides from the config

    def test_the_orchestrator_never_enables_eSignet_for_the_reference_profile(self):
        text = (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text()
        self.assertIn("enabled = (env['profile'] != 'rdi-reference' and", text)


if __name__ == '__main__':
    unittest.main()

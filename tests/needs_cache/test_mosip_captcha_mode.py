"""MOSIP pre-registration CAPTCHA is an explicit, disabled-by-default setting that is honoured end to end.

Off: no key is needed or read, the mosip-captcha Secret carries explicitly empty values (a stated absence, not a placeholder), and
config-server keeps its pre-registration CAPTCHA override on so the service skips the check. On: the owner's real pair is required,
the override is turned off so the upstream default (`true`) applies, and a placeholder is refused."""
import copy
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[2]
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




if __name__ == '__main__':
    unittest.main()

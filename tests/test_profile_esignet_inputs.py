"""eSignet reCAPTCHA follows the environment setting: off by default for hackathon, on with real keys later."""
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'tests'))
CACHE = KIT / 'private/upstream-artifacts'
from kit_environments import reference


@unittest.skipUnless(CACHE.is_dir(), 'locked chart cache required')
class Captcha(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from profile_render import offline_config, offline_esignet_credentials
        import registered_config
        enabled = registered_config.patched(hackathon_small=registered_config.ESIGNET_ON)      # the checked-in environment leaves eSignet off
        enabled.start()
        cls.addClassCleanup(enabled.stop)
        cls.config = offline_config('hackathon-small')
        cls.base = json.loads((KIT / 'upstream-lock.json').read_bytes())
        cls.supplement = json.loads((KIT / 'terraform/esignet-lock.json').read_bytes())
        cls.credentials = offline_esignet_credentials()

    def compile(self, captcha, credentials=None):
        from profile_esignet_inputs import compile_profile_esignet
        return compile_profile_esignet(self.config, credentials or self.credentials, self.base, self.supplement, CACHE, captcha)

    def application(self, result):
        return json.loads(result['retained']['application']['SPRING_APPLICATION_JSON'])

    def without_keys(self):
        credentials = json.loads(json.dumps(self.credentials))
        for key in ('esignet.captcha.site.key', 'esignet.captcha.secret.key'):
            credentials['application_properties'].pop(key)
        return credentials

    def test_off_needs_no_keys_and_still_satisfies_the_startup_contract(self):
        from profile_esignet_inputs import PLACEHOLDER
        result = self.compile(False, self.without_keys())
        props = self.application(result)
        self.assertEqual(props['mosip.esignet.captcha.required'], '')
        self.assertEqual(props['esignet.captcha.site.key'], PLACEHOLDER)
        self.assertIs(result['retained']['bootstrap_ready'], True)
        self.assertEqual(result['captcha_policy'], 'disabled')

    def test_on_keeps_the_reference_policy_and_demands_real_keys(self):
        from prepare_esignet_environment import CAPTCHA_TEST_KEYS
        from profile_esignet_inputs import PLACEHOLDER
        result = self.compile(True)
        self.assertEqual(self.application(result)['mosip.esignet.captcha.required'], 'send-otp,pwd')
        self.assertEqual(result['captcha_policy'], 'required')
        for bad in (None, PLACEHOLDER, sorted(CAPTCHA_TEST_KEYS)[0]):
            credentials = self.without_keys()
            if bad is not None:
                credentials['application_properties'].update({'esignet.captcha.site.key': bad, 'esignet.captcha.secret.key': bad})
            with self.subTest(keys=bad), self.assertRaisesRegex(ValueError, 'real Google reCAPTCHA pair'):
                self.compile(True, credentials)

    def test_only_captcha_settings_differ_between_on_and_off(self):
        on, off = self.application(self.compile(True)), self.application(self.compile(False))
        self.assertEqual({k for k in set(on) | set(off) if on.get(k) != off.get(k)}, {'mosip.esignet.captcha.required'})
        self.assertEqual(self.compile(True)['inputs'], self.compile(False)['inputs'])

    def test_the_checked_in_environments_leave_captcha_off(self):
        import registered_config
        config = registered_config.checked_in()
        for name in ('hackathon-small', reference()['id']):
            self.assertIs(config['environments'][name]['esignet']['captcha'], False, name)


if __name__ == '__main__':
    unittest.main()

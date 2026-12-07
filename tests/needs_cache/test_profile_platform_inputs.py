"""The profile platform compile reuses the reference prerequisites and omits observation services; module fixtures stay current."""
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'tests'))
CACHE = KIT / 'private/upstream-artifacts'


@unittest.skipUnless(CACHE.is_dir(), 'locked chart cache required')
class ProfilePlatform(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from profile_platform_inputs import compile_profile_platform
        from profile_render import offline_config
        import registered_config
        enabled = registered_config.patched(hackathon_small=registered_config.ESIGNET_ON)      # the fixtures cover eSignet on; the checked-in environment leaves it off
        enabled.start()
        cls.addClassCleanup(enabled.stop)
        cls.lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        cls.config = offline_config('hackathon-small')
        cls.compile = staticmethod(lambda size=None: compile_profile_platform(cls.config, CACHE, cls.lock, size))

    def test_only_the_d5_platform_inputs(self):
        out = self.compile()
        self.assertEqual(set(out), {'global', 'mesh', 'rancher-monitoring-crd'})
        self.assertEqual(out['global']['installation-domain'], self.config['domain'])
        self.assertNotIn('sandboxkit', json.dumps(out))

    def test_size_platform_policy_sets_sidecar_and_istiod_requests(self):
        from profile_platform_inputs import PROXY_LIMITS
        small = self.compile('small')['mesh']['resources'][0]['spec']
        self.assertEqual(small['values']['global']['proxy']['resources'], {'requests': {'cpu': '10m', 'memory': '64Mi'}, 'limits': PROXY_LIMITS})
        self.assertEqual(small['components']['pilot']['k8s']['resources'], {'requests': {'cpu': '100m', 'memory': '512Mi'}})

    def test_module_fixtures_are_current(self):
        from profile_external_inputs import compile_profile_external
        from profile_render import offline_external_credentials
        platform = self.compile()
        external = compile_profile_external(self.config, offline_external_credentials(self.lock, CACHE), platform['global'], CACHE, self.lock)
        for module, outputs in (('profile-platform', platform), ('profile-external', external)):
            for name, content in outputs.items():
                with self.subTest(module=module, input=name):
                    path = KIT / 'terraform/modules' / module / 'test-fixtures' / (name + '.json')
                    self.assertEqual(json.loads(path.read_text()), content, 'regenerate with the compiler --offline-fixture')


if __name__ == '__main__':
    unittest.main()

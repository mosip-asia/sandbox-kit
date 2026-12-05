"""The profile compile follows the selection and size; the rdi-reference compile stays byte-identical."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
CACHE = KIT / 'private/upstream-artifacts'

# Compiles three rdi-reference variants with whichever scripts tree it runs from and prints
# their canonical SHA-256 digests. The lock and chart cache are the current ones for both trees.
DIGEST = textwrap.dedent('''
    import base64, hashlib, json, sys
    from pathlib import Path
    tree, kit, cache = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    sys.path[:0] = [str(tree / 'scripts/implementation'), str(tree / 'scripts/operations')]
    from build_mosip_inputs import compile_mosip, conf_secret_names
    from build_esignet_inputs import compile_esignet
    from build_kit_values import validate_configuration
    from kit_environments import reference
    lock = json.loads((kit / 'upstream-lock.json').read_bytes())
    config = {'profile': 'rdi-reference', 'environment': 'sandboxkit', 'domain': 'sandboxkit.sandbox.fixture.invalid',
              'cluster_id': 'offline-fixture', 'workload_values': {}, 'offline_fixture': True}
    secrets = {n: 'F' * 16 for n in conf_secret_names(lock, cache)}
    secrets['mosip-ida-kyc-token-secret'] = base64.b64encode(b'F' * 32).decode()
    secrets['mosip-partner-crypto-p12-password'] = 'fixture-' * 8
    credentials = {'conf_secrets': secrets, 'minio_root_user': 'fixture-user', 'minio_root_password': 'fixture-' * 8}
    digest = lambda value: hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()
    result = {'default': digest(compile_mosip(config, credentials, cache, lock))}
    tuned = dict(config, workload_values={'keymanager': {'resources.requests.cpu': '200m', 'startupProbe.initialDelaySeconds': 180}})
    result['workload_values'] = digest(compile_mosip(tuned, credentials, cache, lock))
    esignet_config = dict(config, capabilities={'esignet': {'enabled': True}})
    esignet_credentials = {'redis_password': 'F' * 32, 'db_user_password': 'F' * 32, 'hsm_pin': '12345678',
                           'minio_root_user': 'fixture', 'minio_root_password': 'F' * 32,
                           'application_properties': {k: 'fixture' for k in ['mosip.esignet.misp.key', 'mosip.ida.client.secret',
                                                                             'esignet.captcha.site.key', 'esignet.captcha.secret.key']}}
    esignet_lock = compile_esignet(esignet_config, esignet_credentials, lock, json.loads((kit / 'terraform/esignet-lock.json').read_bytes()), cache)['lock']
    result['esignet'] = digest(compile_mosip(esignet_config, credentials, cache, esignet_lock))
    try:
        validate_configuration(dict(config, profile='hackathon'))
        result['default_gate'] = 'open'
    except ValueError as error:
        result['default_gate'] = str(error)
    print(json.dumps(result, sort_keys=True))
''')


def git(*args):
    return subprocess.run(['git', '-C', str(KIT), *args], capture_output=True, text=True)


@unittest.skipUnless(CACHE.is_dir(), 'locked chart cache required')
class ReferenceUnchanged(unittest.TestCase):
    def test_rdi_reference_compile_is_byte_identical_to_the_branch_base(self):
        base = git('merge-base', 'HEAD', 'origin/main')
        if base.returncode or not base.stdout.strip():
            self.skipTest('no merge base with origin/main')
        base = base.stdout.strip()
        with tempfile.TemporaryDirectory() as folder:
            tree = Path(folder) / 'base'
            tree.mkdir()
            archive = subprocess.run(['git', '-C', str(KIT), 'archive', base, 'scripts', 'terraform/upstream',
                                      'terraform/profiles', 'sandbox-kit.config.json'], capture_output=True, check=True).stdout
            subprocess.run(['tar', '-x', '-C', str(tree)], input=archive, check=True)
            # Compare code against the same test configuration, not the deployment config stored in Git.
            (tree / 'sandbox-kit.config.json').write_bytes((KIT / 'sandbox-kit.config.json').read_bytes())
            script = Path(folder) / 'digest.py'
            script.write_text(DIGEST)
            run = lambda root: json.loads(subprocess.run([sys.executable, '-I', str(script), str(root), str(KIT), str(CACHE)],
                                                         capture_output=True, text=True, check=True, timeout=600).stdout)
            before, after = run(tree), run(KIT)
        self.assertEqual(before, after)
        self.assertEqual(after['default_gate'], 'Hackathon deployment/value compilation is gated')


@unittest.skipUnless(CACHE.is_dir(), 'locked chart cache required')
class HackathonCompile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from profile_render import offline_config, offline_esignet_credentials, offline_mosip_credentials
        from build_esignet_inputs import compile_esignet
        from profile_selection import load, module_components
        import registered_config
        enabled = registered_config.patched(hackathon_small=registered_config.ESIGNET_ON)      # the checked-in environment leaves eSignet off
        enabled.start()
        cls.addClassCleanup(enabled.stop)
        cls.config = offline_config('hackathon-small')
        base = json.loads((KIT / 'upstream-lock.json').read_bytes())
        cls.lock = compile_esignet(cls.config, offline_esignet_credentials(), base, json.loads((KIT / 'terraform/esignet-lock.json').read_bytes()), CACHE)['lock']
        cls.credentials = offline_mosip_credentials(cls.lock, CACHE)
        # The selection as hackathon-small declares it in sandbox-kit.config.json (D1: OTP on for R0).
        from kit_environments import environment
        from profile_selection import for_environment
        cls.selection = for_environment(environment('hackathon-small'))
        cls.kept = {c['name'] for c in module_components(cls.selection)}

    def compile(self, config=None, selection=None, size=None):
        from build_mosip_inputs import compile_mosip
        from profile_mosip_inputs import compile_profile_mosip
        if selection is None and size is None:
            return compile_mosip(config or self.config, self.credentials, CACHE, self.lock)
        return compile_profile_mosip(config or self.config, self.credentials, CACHE, self.lock, selection, size)

    def test_outputs_follow_the_selection_and_are_deterministic(self):
        first = self.compile()
        self.assertEqual(first, self.compile())
        self.assertEqual(set(first), self.kept | {'conf-secrets'})
        text = json.dumps(first)
        # Nothing of the reference environment leaks into another environment's inputs.
        self.assertNotIn('sandboxkit', text)
        self.assertIn(self.config['domain'], text)

    def test_onboarder_runs_only_the_ida_module(self):
        sets = self.compile()['partner-onboarder']['sets']
        enabled = [sets['onboarding.modules[%d].name' % i] for i in range(len(self.selection['onboarder_modules']))
                   if sets['onboarding.modules[%d].enabled' % i] is True]
        self.assertEqual(enabled, ['ida'])
        self.assertEqual(sets['onboarding.secrets.s3.s3-user-secret'], self.credentials['minio_root_password'])

    def test_config_server_serves_esignet_host_and_one_kafka_broker_from_the_first_apply(self):
        env = {e['name']: e.get('value') for e in self.compile()['config-server']['values']['extraEnvVars'] if e.get('enabled')}
        self.assertEqual(env['SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_MOSIP_ESIGNET_HOST'], 'esignet.' + self.config['domain'])
        self.assertEqual(env['SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_MOSIP_IDA_KAFKA_BOOTSTRAP_SERVERS'],
                         self.selection['config_overrides']['mosip.ida.kafka.bootstrap.servers']['value'])
        props = json.loads(env['SPRING_APPLICATION_JSON'])['spring']['cloud']['config']['server']['overrides']
        self.assertEqual(props['[mosip.esignet.discovery.issuer-id]'], 'https://esignet.' + self.config['domain'])

    def test_otp_group_and_kept_workload_values_reach_the_compile(self):
        selection = copy.deepcopy(self.selection)
        selection['optional_groups']['otp']['enabled'] = True
        config = dict(self.config, workload_values={'keymanager': {'resources.requests.cpu': '200m'}})
        out = self.compile(config, selection, size='full')
        self.assertTrue({'otpmanager', 'notifier', 'ida-otp', 'mock-smtp'} <= set(out))
        self.assertEqual(out['keymanager']['sets']['resources.requests.cpu'], '200m')

    def test_refuses_without_esignet_outside_the_selection_and_bad_overrides(self):
        with self.assertRaisesRegex(ValueError, 'esignet'):
            self.compile(dict(self.config, capabilities={'esignet': {'enabled': False}}))
        with self.assertRaisesRegex(ValueError, 'outside the selection'):
            self.compile(dict(self.config, workload_values={'regproc-group1': {'resources.requests.cpu': '100m'}}))
        broken = copy.deepcopy(self.selection)
        broken['config_overrides']['Bad-Key'] = {'value': 'x', 'why': 'test'}
        with self.assertRaisesRegex(ValueError, 'dotted lower-case key'):
            self.compile(selection=broken)

    def test_default_size_applies_resolved_values_and_configured_values_win(self):
        from profile_sizes import load_sizes, resolved
        default = load_sizes('hackathon')['default_size']
        values = resolved('hackathon')['sizes'][default]['workload_values']
        self.assertTrue(values)
        out = self.compile()
        mosip = {r: rows for r, rows in values.items() if r in out}
        self.assertTrue(mosip)
        for release, rows in mosip.items():
            for key, value in rows.items():
                self.assertEqual(out[release]['sets'][key], value, (release, key))
        config = dict(self.config, workload_values={'keymanager': {'resources.requests.cpu': '123m'}})
        self.assertEqual(self.compile(config)['keymanager']['sets']['resources.requests.cpu'], '123m')

    def test_full_size_keeps_chart_requests_and_heaps(self):
        out = self.compile(size='full')
        self.assertFalse(any(k.startswith('resources.requests') for row in out.values() for k in row.get('sets', {})))
        self.assertFalse(any('additionalResources.javaOpts' in row.get('sets', {}) for row in out.values()))

    def test_capped_size_rewrites_heap_flags_only(self):
        out = self.compile(size='nano')
        opts = out['keymanager']['sets']['additionalResources.javaOpts']
        self.assertTrue(opts.endswith('-Xms512m -Xmx1536m'))
        self.assertIn('-XX:+UseZGC', opts)
        self.assertNotIn('SoftMaxHeapSize', opts)
        self.assertEqual(len([f for f in opts.split() if f.startswith('-Xm')]), 2)
        self.assertTrue(out['authmanager']['sets']['additionalResources.javaOpts'].endswith('-Xms256m -Xmx768m'))
        with self.assertRaisesRegex(ValueError, 'Unknown size'):
            self.compile(size='huge')

    def test_environment_file_drives_domain_and_the_esignet_captcha_override(self):
        def override(out):
            entries = [e for key in ('envVariables', 'extraEnvVars') for e in out['config-server']['values'].get(key, [])
                       if e['name'] == 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_MOSIP_ESIGNET_CAPTCHA_REQUIRED_ESIGNET_OVERRIDE']
            self.assertEqual(len(entries), 1)
            self.assertTrue(entries[0]['enabled'])
            return entries[0]['value']
        from kit_environments import environment
        declared = environment('hackathon-small')
        self.assertIs(declared['esignet']['captcha'], False)
        self.assertEqual(override(self.compile()), '')
        on = dict(declared, esignet={'captcha': True})
        from profile_mosip_inputs import compile_profile_mosip
        self.assertEqual(override(compile_profile_mosip(self.config, self.credentials, CACHE, self.lock, environment=on)), 'send-otp,pwd')
        with self.assertRaisesRegex(ValueError, 'differs from sandbox-kit.config.json'):
            self.compile(dict(self.config, domain='hackathon-small.example.invalid'))

    def test_existing_callers_still_refuse_the_hackathon_profile(self):
        from build_kit_values import compile_inputs, validate_configuration
        with self.assertRaisesRegex(ValueError, 'gated'):
            validate_configuration(self.config)
        with self.assertRaisesRegex(ValueError, 'gated'):
            compile_inputs(self.config, 'keymanager', {}, {}, None, self.lock)
        from build_mosip_inputs import compile_mosip
        with self.assertRaisesRegex(ValueError, 'gated'):
            compile_mosip(dict(self.config, profile='other'), self.credentials, CACHE, self.lock)


if __name__ == '__main__':
    unittest.main()

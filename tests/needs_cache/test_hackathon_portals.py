"""The hackathon profile's Admin and Pre-registration portals as optional groups, and the explicit-empty CAPTCHA Secret.

`portals` is the smallest group that serves the agreed page journeys: the two UIs and the pre-registration gateway, with the routing
and namespace copies they need. `portal-services` adds the backends, their two databases and the PRID generator. Neither is on by
default. Page load is what `portals` supports; it is not a claim that either portal works end to end."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import kit_environments as ke
import profile_selection as ps

PROFILE = KIT / 'terraform/profiles/hackathon'
UIS = {'admin-ui', 'prereg-ui', 'prereg-gateway'}
SERVICES = {'admin-hotlist', 'admin-service', 'prereg-application', 'prereg-batchjob', 'prereg-booking', 'prereg-datasync', 'pridgenerator'}
ROUTING = {'admin/admin-proxy', 'admin/admin-proxy-configmap', 'admin/admin-proxy-service', 'prereg/local-rate-limit'}


def plan(state):
    return json.loads((PROFILE / ('tiers.%s.json' % state if state else 'tiers.json')).read_text())


def releases(tier_plan):
    return {name for tier in tier_plan['tiers'].values() for name in tier}






CACHE = KIT / 'private/upstream-artifacts'


@unittest.skipUnless(CACHE.is_dir(), 'locked chart cache required')
class PortalInputs(unittest.TestCase):
    """The database and credential needs of the groups, compiled from the pinned charts exactly as a hackathon review does."""
    @classmethod
    def setUpClass(cls):
        from profile_render import offline_config, offline_external_credentials
        cls.lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        cls.config = offline_config('hackathon-small')
        cls.credentials = offline_external_credentials(cls.lock, CACHE)
        cls.selection = ps.load('hackathon')

    def databases(self, groups):
        from profile_external_inputs import compile_profile_external
        selection = ps.with_groups(self.selection, groups) if groups else self.selection
        out = compile_profile_external(self.config, self.credentials, {'installation-domain': self.config['domain']}, CACHE, self.lock, selection, 'full')
        flags = {k.split('.')[1]: v for k, v in out['postgres-init']['sets'].items() if k.startswith('databases.') and k.endswith('.enabled')}
        return {db for db, on in flags.items() if on == 'true'}

    def test_postgres_init_creates_the_portal_databases_only_with_portal_services(self):
        base = self.databases([])
        self.assertFalse(base & {'mosip_hotlist', 'mosip_prereg'})
        self.assertEqual(self.databases(['otp', 'portals']), base)                          # the UIs use no database
        self.assertEqual(self.databases(['otp', 'portals', 'portal-services']) - base, {'mosip_hotlist', 'mosip_prereg'})

    def test_the_portal_client_credentials_are_already_generated_and_reach_config_server(self):
        names = set(self.credentials['keycloak_client_secrets'])
        self.assertLessEqual({'mosip_admin_client_secret', 'mosip_admin_services_client_secret', 'mosip_prereg_client_secret'}, names)
        self.assertIn('Secret/keycloak/keycloak-client-secrets', self.selection['copies']['config-server'])   # config-server reads them there

    def test_the_schema_sources_for_both_databases_are_locked(self):
        purposes = {row['purpose'] for row in self.lock['resolved_config_data_sources']}
        self.assertLessEqual({'schema:mosip_hotlist', 'schema:mosip_prereg'}, purposes)


@unittest.skipUnless(CACHE.is_dir(), 'locked chart cache required')
class PortalCompile(unittest.TestCase):
    """The real MOSIP compile for hackathon-small with the portals group on: the three releases come out with this environment's hosts."""
    @classmethod
    def setUpClass(cls):
        from build_esignet_inputs import compile_esignet
        from profile_render import offline_config, offline_esignet_credentials, offline_mosip_credentials
        cls.config = offline_config('hackathon-small')
        base = json.loads((KIT / 'upstream-lock.json').read_bytes())
        cls.lock = compile_esignet(cls.config, offline_esignet_credentials(), base, json.loads((KIT / 'terraform/esignet-lock.json').read_bytes()), CACHE)['lock']
        cls.credentials = offline_mosip_credentials(cls.lock, CACHE)
        declared = ke.load()
        declared['environments']['hackathon-small']['optional_groups']['portals'] = True
        cls.selection = ps.for_environment(ke.environment('hackathon-small', declared))

    def compile(self):
        from profile_mosip_inputs import compile_profile_mosip
        return compile_profile_mosip(self.config, self.credentials, CACHE, self.lock, self.selection, None)

    def test_the_three_releases_compile_with_this_environments_hosts_and_nothing_of_another(self):
        out = self.compile()
        domain = self.config['domain']
        self.assertTrue(UIS <= set(out))
        self.assertFalse(SERVICES & set(out))                                       # the backends are not part of the group
        self.assertEqual(out['admin-ui']['sets']['istio.hosts[0]'], 'admin.' + domain)
        self.assertEqual(out['admin-ui']['sets']['admin.apiUrl'], 'https://api-internal.%s/v1/' % domain)
        self.assertEqual(out['prereg-ui']['sets']['prereg.apiHost'], 'prereg.' + domain)
        self.assertEqual(out['prereg-gateway']['sets']['istio.host'], 'prereg.' + domain)
        self.assertEqual(out['prereg-gateway']['sets']['istio.name'], 'prereg-gateway')
        self.assertNotIn('sandboxkit', json.dumps(out))
        self.assertEqual(out, self.compile())                                       # deterministic

    def test_pre_registration_captcha_stays_off_in_config_server(self):
        values = self.compile()['config-server']['values']
        entry = [e for key in ('envVariables', 'extraEnvVars') for e in values.get(key, [])
                 if e.get('name') == 'SPRING_CLOUD_CONFIG_SERVER_OVERRIDES_MOSIP_PREREGISTRATION_CAPTCHA_ENABLE_OVERRIDE']
        self.assertEqual([(e['enabled'], e['value']) for e in entry], [(True, 'false')])


@unittest.skipUnless(CACHE.is_dir(), 'locked chart cache required')
class PortalCredentialFlow(unittest.TestCase):
    """Generation-scoped creation, protected handoff and consumption of the client and admin credentials, with the real generators and
    compile, a store that behaves like the chain secret store, and no value printed or placed in a public-facing field."""
    PORTAL_CLIENTS = {'mosip_admin_client_secret', 'mosip_admin_services_client_secret', 'mosip_prereg_client_secret'}

    class Store:
        """One generation's secret store: the first writer wins and every reader gets the stored winner."""
        def __init__(self):
            self.objects, self.reads = {}, 0

        def create_or_read(self, name, raw):
            self.reads += 1
            return self.objects.setdefault(name, bytes(raw)), 'v1'

    @classmethod
    def setUpClass(cls):
        import runner_credentials
        cls.lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
        cls.runner_credentials = runner_credentials

    def bundle(self, store=None):
        store = store or self.Store()
        return self.runner_credentials.generate_and_retain(store, self.lock, CACHE)[0], store

    def test_the_bundle_is_created_once_per_generation_and_reused_by_every_later_stage(self):
        first, store = self.bundle()
        again, _ = self.bundle(store)
        self.assertEqual(first, again)                                              # the stored winner, never a second set
        self.assertEqual(list(store.objects), ['runner-inputs'])
        other, _ = self.bundle()                                                    # another generation draws its own values
        self.assertNotEqual(first['external_generated']['keycloak_client_secrets'], other['external_generated']['keycloak_client_secrets'])

    def test_the_portal_client_secrets_and_the_admin_password_are_generated_long_and_distinct(self):
        bundle, _ = self.bundle()
        clients = bundle['external_generated']['keycloak_client_secrets']
        self.assertLessEqual(self.PORTAL_CLIENTS, set(clients))
        values = [clients[name] for name in self.PORTAL_CLIENTS] + [bundle['external_generated']['keycloak_admin_password']]
        self.assertTrue(all(isinstance(v, str) and len(v) >= 32 for v in values))
        self.assertEqual(len(set(values)), len(values))

    def test_the_compiled_inputs_consume_those_secrets_and_never_carry_the_captcha_marker_or_a_filler(self):
        import platform_review_runner as runner
        from build_external_bootstrap import CAPTCHA_KEYS
        bundle, _ = self.bundle()
        credentials = dict(bundle['external_generated'], postgres_root_password='p' * 48)
        _, external, _, admin_password = runner.compile_inputs('hackathon-small', 'small', CACHE, credentials, self.lock)
        text = json.dumps(external)
        self.assertNotIn('captcha', bundle['external_generated']['bootstrap'])       # the retained bundle never holds a CAPTCHA value at all
        self.assertNotIn('runtime-value-required', text)
        secret = next(o for o in external['bootstrap']['resources'] if o['kind'] == 'Secret' and o['metadata']['name'] == 'mosip-captcha')
        self.assertEqual(secret['data'], dict.fromkeys(CAPTCHA_KEYS, ''))
        clients = bundle['external_generated']['keycloak_client_secrets']
        for name in self.PORTAL_CLIENTS:
            self.assertIn(clients[name], text)                                     # delivered to keycloak-init, where the clients are created
        self.assertIn(bundle['external_generated']['keycloak_admin_password'], text)    # the Main Keycloak admin credential the journey signs in with
        self.assertEqual(admin_password, 'p' * 48)                                  # the fourth value is the database placeholder the handoff replaces

    def test_a_refusal_never_quotes_a_secret_value(self):
        import selection_credentials
        from build_external_bootstrap import CAPTCHA_KEYS
        import profile_external_inputs as pei
        config = {'domain': ke.environment('hackathon-small')['domain'], 'environment': 'hackathon-small'}
        credentials = {'minio_root_user': 'kit', 'minio_root_password': 'M' * 40, 's3_pretext_value': '',
                       'captcha': dict.fromkeys(CAPTCHA_KEYS, 'LEAKME-captcha-value')}
        with self.assertRaises(ValueError) as caught:
            pei.bootstrap_objects(config, credentials, {'installation-domain': config['domain']}, ps.load('hackathon'))
        self.assertNotIn('LEAKME', str(caught.exception))






if __name__ == '__main__':
    unittest.main()

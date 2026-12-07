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

KIT = Path(__file__).resolve().parents[1]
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


class Groups(unittest.TestCase):
    def setUp(self):
        self.selection = ps.load('hackathon')

    def test_both_groups_are_off_by_default_and_own_exactly_their_members(self):
        groups = self.selection['optional_groups']
        self.assertEqual((groups['portals']['enabled'], groups['portal-services']['enabled']), (False, False))
        self.assertEqual(set(groups['portals']['components']), UIS)
        self.assertEqual(set(groups['portal-services']['components']), SERVICES)
        self.assertEqual(groups['portal-services']['requires'], ['portals', 'otp'])
        self.assertNotIn('requires', groups['portals'])
        for name in UIS | SERVICES:                                              # a member is never also excluded
            self.assertNotIn(name, self.selection['excluded'])
        self.assertEqual(ps.check(self.selection, None, raw=json.dumps(self.selection)), [])

    def test_the_default_deployment_is_unchanged(self):
        kept = ps.kept_names(self.selection)
        self.assertFalse(kept & (UIS | SERVICES))
        self.assertEqual(ps.kept_databases(self.selection), sorted(self.selection['databases']['keep']))
        self.assertEqual(set(ps.kept_namespaces(self.selection)) & {'admin', 'prereg'}, set())

    def test_a_group_whose_requirements_are_off_is_refused_in_the_selection_the_config_and_the_plans(self):
        env = ke.environment('hackathon-small')
        env['optional_groups'] = {'portal-services': True, 'portals': False, 'otp': True}
        with self.assertRaisesRegex(ValueError, 'portal-services needs portals'):
            ps.for_environment(env)
        env['optional_groups'] = {'portal-services': True, 'portals': True, 'otp': False}
        with self.assertRaisesRegex(ValueError, 'portal-services needs otp'):
            ps.for_environment(env)
        config = ke.load()
        config['environments']['hackathon-small']['optional_groups'].update({'portal-services': True, 'portals': False})
        self.assertTrue(any('portal-services needs portals on' in p for p in ke.check(config)))
        config['environments']['hackathon-small']['optional_groups'].update({'portals': True, 'otp': False})
        self.assertTrue(any('portal-services needs otp on' in p for p in ke.check(config)))
        config['environments']['hackathon-small']['optional_groups'].update({'portals': True, 'otp': True})
        self.assertEqual([p for p in ke.check(config) if 'needs' in p], [])                 # the requirements are met; its fit is a separate check
        config['environments']['hackathon-small']['optional_groups']['portal-services'] = False
        self.assertEqual(ke.check(config), [])

    def test_a_tier_plan_exists_for_every_deployable_state_and_for_no_other(self):
        states = {label for label, _ in ps.group_states(self.selection)}
        files = {p.name[len('tiers.'):-len('.json')] if p.name != 'tiers.json' else 'none' for p in PROFILE.glob('tiers*.json')}
        self.assertEqual(files, states)
        self.assertNotIn('portal-services', files)                                # not deployable without its requirements
        self.assertNotIn('portal-services+portals', files)                        # still needs otp
        self.assertIn('otp+portal-services+portals', files)

    def test_portals_adds_exactly_the_two_uis_the_gateway_and_their_routing_and_copies(self):
        base, portals = plan(None), plan('portals')
        self.assertEqual(releases(portals) - releases(base), UIS)
        self.assertEqual(releases(base) - releases(portals), set())
        self.assertEqual(set(portals['routing_keys']) - set(base['routing_keys']), ROUTING)
        self.assertEqual(set(portals['namespaces']) - set(base['namespaces']), {'admin', 'prereg'})
        copied = {key for key in portals['copies']['shared']} - {key for key in base['copies']['shared']}
        self.assertEqual(copied, {'%s/%s/%s' % (kind, ns, name) for ns in ('admin', 'prereg')
                                  for kind, name in (('ConfigMap', 'artifactory-share'), ('ConfigMap', 'config-server-share'), ('ConfigMap', 'global'))})
        self.assertEqual(ps.kept_databases(ps.with_groups(self.selection, ['portals'])), ps.kept_databases(self.selection))   # the UIs use no database

    def test_the_routing_objects_the_plans_name_exist_in_the_reference_module(self):
        routing = json.loads((KIT / 'terraform/modules/mosip-applications/routing.json').read_text())
        self.assertLessEqual(ROUTING, set(routing))

    def test_portal_services_adds_the_backends_and_two_databases_only_when_on(self):
        full = plan('otp+portal-services+portals')
        self.assertEqual(releases(full) - releases(plan('otp+portals')), SERVICES)
        on = ps.with_groups(self.selection, ['otp', 'portals', 'portal-services'])
        self.assertEqual(set(ps.kept_databases(on)) - set(ps.kept_databases(self.selection)), {'mosip_hotlist', 'mosip_prereg'})
        self.assertEqual(set(ps.kept_databases(ps.with_groups(self.selection, ['otp', 'portals']))), set(ps.kept_databases(self.selection)))

    def test_every_dependency_the_group_leaves_out_is_accepted_with_a_stated_reason(self):
        accepted = {(r['from'], r['to']): r for r in self.selection['accepted_references']}
        for target in ('regproc-trans', 'regproc-group1', 'regproc-status', 'digitalcard'):
            self.assertIn(('admin-service', target), accepted)
        syncdata = accepted[('*', 'syncdata')]
        self.assertEqual(set(syncdata['keys']), {'mosip.preregistration.id-schema', 'syncdata.resource.url'})
        self.assertIn('creating an application is not supported', syncdata['why'])
        for rule in accepted.values():
            self.assertTrue(rule['why'].strip())

    def test_the_portal_group_notes_do_not_claim_more_than_a_page_load(self):
        note = self.selection['optional_groups']['portals']['note']
        self.assertIn('Page load is what this proves', note)
        self.assertIn('not deployed unless portal-services', note)

    def test_the_shipped_hackathon_baseline_has_no_portals_as_the_track_2_spec_requires(self):
        groups = ke.load()['environments']['hackathon-small']['optional_groups']
        self.assertNotIn('portals', groups)
        self.assertNotIn('portal-services', groups)
        self.assertEqual(ke.check(ke.load()), [])
        kept = ps.kept_names(ps.for_environment(ke.environment('hackathon-small')))
        self.assertFalse(UIS & kept)
        self.assertFalse(SERVICES & kept)

    def test_the_optional_portals_capability_is_intact_and_still_selects_only_the_pages(self):
        declared = dict(ke.environment('hackathon-small'), optional_groups={'otp': True, 'esignet': False, 'portals': True, 'portal-services': False})
        kept = ps.kept_names(ps.for_environment(declared))
        self.assertTrue(UIS <= kept)
        self.assertFalse(SERVICES & kept)

    def test_the_recorded_fit_covers_the_portal_states_and_names_the_one_that_does_not_fit(self):
        import profile_sizes
        fit = lambda groups: profile_sizes.fits('hackathon', 'small', ps.with_groups(self.selection, groups))
        self.assertIs(fit(['portals']), True)
        self.assertIs(fit(['otp', 'portals']), True)
        self.assertIs(fit(['otp', 'portals', 'portal-services']), False)             # recorded as not fitting the 8 vCPU / 64 GiB node
        self.assertIsNone(fit(['esignet', 'otp', 'portals']))                        # not resolved: nothing may claim it fits

    def test_enabling_a_group_state_recorded_as_not_fitting_is_refused_by_the_config_check(self):
        config = ke.load()
        config['environments']['hackathon-small']['optional_groups'].update({'portals': True, 'portal-services': True})
        self.assertTrue(any('do not fit a small node' in p for p in ke.check(config)))

    def test_nothing_previously_recorded_in_the_resolved_sizes_was_lowered_or_replaced(self):
        import subprocess
        old = json.loads(subprocess.run(['git', '-C', str(KIT), 'show', 'HEAD:terraform/profiles/hackathon/sizes.resolved.json'],
                                        capture_output=True, text=True).stdout or 'null')
        if old is None:
            self.skipTest('no git history in this checkout')
        new = json.loads((PROFILE / 'sizes.resolved.json').read_text())
        for size, row in old['sizes'].items():
            for state, fit in row['fit_by_groups'].items():
                self.assertEqual(new['sizes'][size]['fit_by_groups'][state], fit)
            for release, values in row['workload_values'].items():
                self.assertEqual(new['sizes'][size]['workload_values'][release], values)

    def test_the_supplement_never_lowers_a_recorded_number_and_refuses_an_unrecorded_base_or_a_repeat(self):
        import profile_sizes
        def ledger(groups, cpu, mem, values):
            return {'enabled_groups': groups, 'sizes': {'small': {'node': {'vcpu': 8}, 'node_requests': {'cpu_m': cpu, 'memory_mi': mem},
                    'fit': {'cpu_headroom_m': 8000 - cpu, 'memory_headroom_mi': 65024 - mem, 'fits': True}, 'workload_values': values}}}
        base, more = ledger(['otp'], 1000, 1000, {}), ledger(['otp', 'portals'], 1100, 1400, {'admin-ui': {'x.requests.cpu': '20m'}})
        text = profile_sizes.supplement_resolved('hackathon', 'small', base | {'enabled_groups': ['otp']}, more | {'enabled_groups': ['otp', 'extra']})
        self.assertEqual(json.loads(text)['sizes']['small']['fit_by_groups']['extra+otp']['node_requests'], {'cpu_m': 7925.0, 'memory_mi': 61542})
        with self.assertRaisesRegex(ValueError, 'not recorded'):
            profile_sizes.supplement_resolved('hackathon', 'small', ledger(['esignet'], 1, 1, {}), more)
        with self.assertRaisesRegex(ValueError, 'already recorded'):
            profile_sizes.supplement_resolved('hackathon', 'small', base, ledger(['otp', 'portals'], 1100, 1400, {}))


class CaptchaSecret(unittest.TestCase):
    """A selection profile never runs MOSIP CAPTCHA, so the Secret holds explicitly empty values, not generated placeholders."""
    def credentials(self, value):
        from build_external_bootstrap import CAPTCHA_KEYS
        return {'minio_root_user': 'kit', 'minio_root_password': 'm' * 40, 's3_pretext_value': '', 'captcha': {k: value for k in CAPTCHA_KEYS}}

    def objects(self, captcha):
        import profile_external_inputs as pei
        config = {'domain': ke.environment('hackathon-small')['domain'], 'environment': 'hackathon-small'}
        return pei.bootstrap_objects(config, self.credentials(captcha), {'installation-domain': config['domain']}, ps.load('hackathon'))[0]

    def test_the_generated_credentials_carry_no_captcha_value(self):
        import selection_credentials
        from build_external_bootstrap import CAPTCHA_KEYS
        made = selection_credentials.generate('hackathon-small', ['c1'], CAPTCHA_KEYS)
        self.assertEqual(made['bootstrap']['captcha'], dict.fromkeys(CAPTCHA_KEYS, ''))

    def test_the_bootstrap_secret_has_every_key_the_charts_read_and_each_is_empty(self):
        from build_external_bootstrap import CAPTCHA_KEYS
        secret = next(o for o in self.objects('') if o['kind'] == 'Secret' and o['metadata']['name'] == 'mosip-captcha')
        self.assertEqual(set(secret['data']), set(CAPTCHA_KEYS))
        self.assertEqual(set(secret['data'].values()), {''})

    def test_a_real_or_placeholder_value_is_refused_for_a_selection_profile(self):
        for value in ('placeholder', 'fixture-not-used', 'x'):
            with self.assertRaisesRegex(ValueError, 'explicitly empty'):
                self.objects(value)


CACHE = KIT / 'private/upstream-artifacts'








class AppliedPlanMatchesTheContract(unittest.TestCase):
    """Run 45745269877: the contract listed admin-ui and prereg-ui, but the MOSIP stage bound a fixed `tiers.otp.json`, so the portals were never applied and verify found no `admin`
    namespace. The plan the template binds must be the one for the environment's group state, so what is applied is what is verified."""
    def plan_releases(self, plan_path):
        plan = json.loads((KIT / plan_path).read_text())
        return {name for tier in plan['tiers'].values() for name in tier}

    def test_the_bound_plan_for_the_default_baseline_is_otp_only(self):
        import selection_template as st
        path = st.applications_plan('hackathon-small')
        self.assertEqual(path, 'terraform/profiles/hackathon/tiers.otp.json')
        released = self.plan_releases(path)
        self.assertLessEqual({'mock-smtp', 'otpmanager', 'notifier', 'ida-otp'}, released)
        self.assertFalse({'admin-ui', 'prereg-ui', 'prereg-gateway', 'esignet', 'oidc-ui', 'admin-service', 'prereg-application'} & released)

    def test_every_group_state_the_config_can_declare_has_a_plan_and_the_portals_are_in_it_only_when_on(self):
        import selection_template as st
        import kit_environments as ke
        config = ke.load()
        base = ke.environment('hackathon-small', config)
        for portals in (True, False):
            declared = dict(base, optional_groups=dict(base.get('optional_groups', {}), **{'portals': portals, 'portal-services': False}))
            with mock.patch.object(ke, 'environment', return_value=declared):
                path = st.applications_plan('hackathon-small')
            released = self.plan_releases(path)
            self.assertEqual({'admin-ui', 'prereg-ui', 'prereg-gateway'} <= released, portals, path)
            self.assertEqual('portals' in path, portals)

    def test_a_state_without_a_generated_plan_is_refused_not_guessed(self):
        import selection_template as st
        import kit_environments as ke
        base = ke.environment('hackathon-small', ke.load())
        declared = dict(base, optional_groups=dict(base.get('optional_groups', {}), **{'portals': False, 'portal-services': True}))
        with mock.patch.object(ke, 'environment', return_value=declared):
            with self.assertRaises(ValueError):
                st.applications_plan('hackathon-small')


class EverySelectionDeploysWhatItVerifies(unittest.TestCase):
    """For every optional-group selection the environment can declare, the tier plan the MOSIP stage applies and the components the workload contract and the compiled inputs
    are built from come from the same selection. Run 45745269877 had a contract that listed the portals and a plan that did not."""
    def states(self):
        selection = ps.load('hackathon')
        names = sorted(selection['optional_groups'])
        import itertools
        for count in range(len(names) + 1):
            for chosen in itertools.combinations(names, count):
                state = ps.with_groups(ps.with_groups(selection, names, enabled=False), chosen)
                if not ps.unmet_requirements(state):
                    yield chosen, state

    def test_each_deployable_state_has_a_plan_whose_releases_are_exactly_the_kept_components_without_esignet(self):
        import selection_template as st
        base = ke.environment('hackathon-small')
        count = 0
        for chosen, state in self.states():
            groups = {name: (name in chosen) for name in state['optional_groups']}
            declared = dict(base, optional_groups=groups)
            with mock.patch.object(ke, 'environment', return_value=declared):
                path = st.applications_plan('hackathon-small')
            plan = json.loads((KIT / path).read_text())
            released = {name for tier in plan['tiers'].values() for name in tier}
            no_esignet = ps.with_groups(state, ['esignet'], enabled=False)
            contract_side = {c['name'] for c in ps.module_components(no_esignet)}      # what selection_workload_contract and compiled_mosip iterate
            self.assertEqual(released, contract_side, 'state %s: the plan %s differs from the contract\'s components' % (chosen, path))
            count += 1
        self.assertGreaterEqual(count, 6)

    def test_the_compiled_inputs_and_the_contract_workloads_cover_the_plans_releases_when_the_cache_is_present(self):
        cache = KIT / 'private/upstream-artifacts'
        if not cache.is_dir():
            self.skipTest('locked chart cache required')
        import selection_template as st
        base = ke.environment('hackathon-small')
        for portals in (False, True):
            declared = dict(base, optional_groups=dict(base.get('optional_groups', {}), portals=portals))
            with mock.patch.object(ke, 'environment', return_value=declared):
                inputs, charts, _ = st.compiled_mosip('hackathon-small', 'small', 'minio-user', 'M' * 64)
                path = st.applications_plan('hackathon-small')
            released = {name for tier in json.loads((KIT / path).read_text())['tiers'].values() for name in tier}
            self.assertEqual(released | {'conf-secrets'}, set(inputs), path)
            self.assertEqual(released, set(charts), path)


if __name__ == '__main__':
    unittest.main()

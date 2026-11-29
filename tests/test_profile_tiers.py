"""Generated tiers keep upstream order, gate keygen consumers and match the profile module's static wiring."""
import copy
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from profile_selection import MODULE, module_components, profile_path, selection_profiles
from profile_tiers import build, generate
from build_mosip_inputs import selection as reference_selection

MODULE_DIR = KIT / MODULE


class Tiers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = profile_path('hackathon', 'selection').read_bytes()
        cls.selection = json.loads(cls.raw)
        cls.priorities = {n: r['priority'] for n, r in reference_selection().items()}
        cls.routing = json.loads((KIT / 'terraform/modules/mosip-applications/routing.json').read_text())
        cls.plan = json.loads(profile_path('hackathon', 'tiers').read_text())

    def tier_of(self, plan):
        return {name: int(tier) for tier, rows in plan['tiers'].items() for name in rows}

    def check_rules(self, selection, plan):
        tiers = self.tier_of(plan)
        components = {c['name']: c for c in module_components(selection)}
        self.assertEqual(set(tiers), set(components))
        for name, c in components.items():
            for edge in c['after']:
                self.assertLess(tiers[edge['component']], tiers[name], '%s after %s' % (name, edge['component']))
                if edge['wait'] == 'job_complete':
                    job = components[edge['component']]['job']
                    self.assertIn(job, plan['gates_after']['%02d' % tiers[edge['component']]])
        for a in tiers:
            for b in tiers:
                if tiers[a] < tiers[b]:
                    self.assertLessEqual(self.priorities[a], self.priorities[b], '%s starts before %s against upstream order' % (a, b))
        cap = selection['ordering']['max_services_per_tier']
        for tier, rows in plan['tiers'].items():
            self.assertLessEqual(sum(1 for r in rows.values() if r['kind'] == 'service'), cap, tier)

    def test_checked_in_tiers_are_current_for_every_selection_profile(self):
        for profile in selection_profiles():
            plans = build(profile)
            self.assertIn(profile_path(profile, 'tiers'), plans, 'the default state keeps tiers.json')
            for path, text in plans.items():
                with self.subTest(profile=profile, plan=path.name):
                    self.assertEqual(path.read_text(), text)
                    self.assertEqual(json.loads(text)['profile'], profile)

    def test_every_group_state_plan_satisfies_the_rules(self):
        from profile_selection import group_states, tiers_path
        for state, selection in group_states(self.selection):
            with self.subTest(state=state):
                plan = json.loads(tiers_path('hackathon', selection).read_text())
                self.assertEqual(plan['optional_groups'], state)
                self.check_rules(selection, plan)
                self.assertEqual(set(self.tier_of(plan)), {c['name'] for c in module_components(selection)})

    def test_rules_hold_for_the_checked_in_plan(self):
        self.check_rules(self.selection, self.plan)
        tiers = self.tier_of(self.plan)
        self.assertEqual(tiers['config-server'], 1)
        self.assertEqual(tiers['artifactory'], 1)
        self.assertGreater(tiers['keymanager'], tiers['kernel-keygen'])
        self.assertGreater(tiers['ida-auth'], tiers['ida-keygen'])
        self.assertGreater(tiers['mosip-file-server'], tiers['partner-onboarder'])
        self.assertEqual(sorted(j for g in self.plan['gates_after'].values() for j in g),
                         ['ida-keygen', 'idrepo-saltgen', 'kernel-keygen', 'partner-onboarder-ida'])

    def test_otp_group_and_a_tighter_cap_still_satisfy_the_rules(self):
        for change in ('otp', 'cap'):
            selection = copy.deepcopy(self.selection)
            if change == 'otp':
                selection['optional_groups']['otp']['enabled'] = True
            else:
                selection['ordering']['max_services_per_tier'] = 3
                selection['ordering']['tier_blocks'] = 20
            raw = json.dumps(selection).encode()
            plan = generate(selection, self.priorities, self.routing, raw)
            with self.subTest(change=change):
                self.check_rules(selection, plan)
        selection = copy.deepcopy(self.selection)
        selection['ordering']['max_services_per_tier'] = 1
        with self.assertRaisesRegex(ValueError, 'tier blocks'):
            generate(selection, self.priorities, self.routing, b'{}')

    def test_edges_against_upstream_order_and_misplaced_producers_are_rejected(self):
        selection = copy.deepcopy(self.selection)
        next(c for c in selection['components'] if c['name'] == 'keymanager')['after'].append(
            {'component': 'identity', 'wait': 'ready', 'why': 'test'})
        with self.assertRaisesRegex(ValueError, 'upstream installs later'):
            generate(selection, self.priorities, self.routing, b'{}')
        selection = copy.deepcopy(self.selection)
        next(c for c in selection['components'] if c['name'] == 'artifactory')['after'].append(
            {'component': 'config-server', 'wait': 'ready', 'why': 'test'})
        with self.assertRaisesRegex(ValueError, 'shared copy source'):
            generate(selection, self.priorities, self.routing, b'{}')

    def test_module_declares_static_tier_and_gate_chain(self):
        source = (MODULE_DIR / 'main.tf').read_text()
        blocks = self.selection['ordering']['tier_blocks']
        self.assertEqual(self.plan['tier_blocks'], blocks)
        tiers = re.findall(r'^module "tier_(\d+)" \{(.*?)^\}', source, re.S | re.M)
        gates = re.findall(r'^data "kubernetes_resource" "gate_after_(\d+)" \{(.*?)^\}', source, re.S | re.M)
        self.assertEqual([int(n) for n, _ in tiers], list(range(1, blocks + 1)))
        self.assertEqual([int(n) for n, _ in gates], list(range(1, blocks)))
        for number, body in tiers:
            n = int(number)
            self.assertIn('source            = "../mosip-release"', body)
            self.assertIn('for_each          = local.plan.tiers["%02d"]' % n, body)
            deps = re.search(r'depends_on\s*=\s*\[(.*?)\]', body).group(1)
            if n == 1:
                self.assertEqual(deps.strip(), 'module.config_copies')
            else:
                self.assertIn('module.tier_%02d' % (n - 1), deps)
                self.assertIn('data.kubernetes_resource.gate_after_%02d' % (n - 1), deps)
        for number, body in gates:
            self.assertIn('for_each    = local.plan.gates_after["%s"]' % number, body)
            self.assertIn('kind        = "Job"', body)
            self.assertIn('module.tier_%s' % number, body)
            self.assertIn('terraform_data.wait_after_%s' % number, body)
            self.assertIn('coalesce(try(self.object.status.succeeded, 0), 0) >= 1', body)
            wait = re.search(r'resource "terraform_data" "wait_after_%s" \{(.*?)^\}' % number, source, re.S | re.M)
            self.assertIsNotNone(wait)
            self.assertIn('depends_on = [module.tier_%s]' % number, wait.group(1))
            self.assertIn('KIT_JOB_WAIT_TIMEOUT_SECONDS = "1200"', wait.group(1))
            self.assertIn('terraform_data.wait_after_%s' % number, body)
        self.assertIn('depends_on     = [module.tier_01]', source.split('module "shared_copies"', 1)[1].split('}', 1)[0])
        sources = set(re.findall(r'^module "[^"]+" \{\n\s+source\s+=\s+"([^"]+)"', source, re.M))
        self.assertEqual(sources, {'../mosip-release', '../mosip-copy'})
        code = '\n'.join(line for line in source.splitlines() if not line.lstrip().startswith('#'))
        self.assertNotIn('sandboxkit', code)

    def test_reused_release_module_accepts_declared_environments_only(self):
        # D6: the reused release module reads sandbox-kit.config.json instead of the reference literal.
        release = (KIT / 'terraform/modules/mosip-release/main.tf').read_text()
        self.assertIn('var.layer == "mosip" ? contains(keys(module.kit.environments), var.environment_id)', release)
        self.assertNotIn('"sandboxkit"', release)

    @unittest.skipUnless(shutil.which('terraform') and (MODULE_DIR / '.terraform').exists(), 'initialized module required')
    def test_module_validates(self):
        result = subprocess.run(['terraform', 'validate', '-no-color'], cwd=MODULE_DIR, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()

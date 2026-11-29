"""Size tiers are registered, well formed, resolved into accepted overrides and applied by name."""
import copy
import json
from pathlib import Path
import re
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from profile_selection import FORBIDDEN_LITERALS, PROFILES, all_groups, kept_names, load, profile_path, registry, selection_profiles
from profile_sizes import check_sizes, load_sizes, resolved, rewrite_java_opts, settings, total_vcpu

# The key rule build_kit_values.compile_inputs applies to workload_values.
WORKLOAD_KEY = re.compile(r'^[A-Za-z][A-Za-z0-9_.]*$')
WORKLOAD_PATH = re.compile(r'\.(requests|limits)\.(cpu|memory)$|\.(initialDelaySeconds|periodSeconds|timeoutSeconds|failureThreshold)$')


class Sizes(unittest.TestCase):
    def test_every_profile_size_file_is_valid_and_uses_registry_names(self):
        for profile in selection_profiles():
            with self.subTest(profile=profile):
                sizes = load_sizes(profile)
                self.assertEqual(check_sizes(sizes), [])
                self.assertLessEqual(set(sizes['sizes']), set(registry()['size_names']))

    def test_resolved_values_are_accepted_overrides_for_selected_releases(self):
        for profile in selection_profiles():
            sizes, done = load_sizes(profile), resolved(profile)
            kept = kept_names(all_groups(load(profile)))
            for name, size in sizes['sizes'].items():
                with self.subTest(profile=profile, size=name):
                    values = done['sizes'][name]['workload_values']
                    if size['requests']['mode'] == 'chart':
                        self.assertEqual(values, {})
                    else:
                        self.assertTrue(values)
                    for release, rows in values.items():
                        self.assertIn(release, kept)
                        for key in rows:
                            self.assertRegex(key, WORKLOAD_KEY)
                            self.assertRegex(key, WORKLOAD_PATH)
                    self.assertEqual(done['sizes'][name]['total_vcpu'], total_vcpu(size))
                    self.assertIn('none', done['sizes'][name]['fit_by_groups'])

    def test_every_declared_environment_fits_its_node_in_its_group_state(self):
        from kit_environments import environment, load as load_environments
        from profile_selection import for_environment
        from profile_sizes import fits
        for env_id, row in load_environments()['environments'].items():
            if row['profile'] not in selection_profiles():
                continue
            env = environment(env_id)
            with self.subTest(environment=env_id):
                self.assertIs(fits(env['profile'], env['size'], for_environment(env)), True)

    def test_hackathon_tiers_follow_the_readme_meaning(self):
        sizes = load_sizes('hackathon')['sizes']
        self.assertEqual(load_sizes('hackathon')['default_size'], 'small')
        self.assertEqual(sizes['full']['requests']['mode'], 'chart')
        self.assertEqual(sizes['small']['requests']['mode'], 'measured')
        self.assertEqual(sizes['nano']['jvm']['mode'], 'cap')
        self.assertLessEqual(total_vcpu(sizes['small']), total_vcpu(sizes['full']))
        self.assertLessEqual(sizes['nano']['node']['memory_gib'], sizes['small']['node']['memory_gib'])
        self.assertEqual((sizes['nano']['node']['vcpu'], sizes['nano']['node']['memory_gib']), (8, 32), 'Track 2 target shape')

    def test_java_opts_rewrite_replaces_or_adds_heap_flags_only(self):
        heap = {'xms': '256m', 'xmx': '768m'}
        self.assertEqual(rewrite_java_opts('-XX:+UseZGC -Xms4000m -Xmx5400m -XX:SoftMaxHeapSize=4000m -Dx=y', heap),
                         '-XX:+UseZGC -Dx=y -Xms256m -Xmx768m')
        self.assertEqual(rewrite_java_opts('-XX:+UseZGC', heap), '-XX:+UseZGC -Xms256m -Xmx768m')

    def test_malformed_size_policies_are_rejected(self):
        base = load_sizes('hackathon')
        cases = []
        broken = copy.deepcopy(base); broken['sizes']['huge'] = broken['sizes']['full']; cases.append(('registry size names', broken))
        broken = copy.deepcopy(base); broken['default_size'] = 'tiny'; cases.append(('default_size', broken))
        broken = copy.deepcopy(base); broken['sizes']['nano']['jvm']['default']['xms'] = '2g'; cases.append(('xms <= xmx', broken))
        broken = copy.deepcopy(base); broken['sizes']['small']['node']['count'] = 2; cases.append(('one Kubernetes node', broken))
        broken = copy.deepcopy(base); broken['sizes']['small']['requests']['mode'] = 'guess'; cases.append(('requests mode', broken))
        broken = copy.deepcopy(base); broken['sizes']['small']['requests']['memory_factor'] = 0.5; cases.append(('at least 1', broken))
        for expected, sizes in cases:
            with self.subTest(expected=expected):
                self.assertTrue(any(expected in p for p in check_sizes(sizes)), check_sizes(sizes))

    def test_settings_pick_the_default_and_refuse_unknown_sizes(self):
        name, size, values = settings('hackathon')
        self.assertEqual(name, 'small')
        self.assertTrue(values)
        self.assertEqual(settings('hackathon', 'full')[2], {})
        with self.assertRaisesRegex(ValueError, 'Unknown size'):
            settings('hackathon', 'huge')

    def test_profile_files_hold_no_environment_literals(self):
        for path in sorted(PROFILES.rglob('*.json')):
            text = path.read_text()
            for pattern, kind in FORBIDDEN_LITERALS:
                with self.subTest(path=path.name, kind=kind):
                    self.assertIsNone(pattern.search(text))


if __name__ == '__main__':
    unittest.main()

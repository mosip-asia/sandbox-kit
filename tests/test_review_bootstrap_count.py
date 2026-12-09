"""review_bootstrap.py counts the resources a bootstrap plan must hold, including the foundation policies."""
import sys
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import load
from review_bootstrap import expected_resource_count

REGISTERED = {'a': {'profile': 'rdi-reference'}, 'b': {'profile': 'hackathon'}, 'c': {'profile': 'hackathon'}}


class BootstrapCount(unittest.TestCase):
    def test_without_foundation_permissions_only_roles_and_state_policies_count(self):
        self.assertEqual(expected_resource_count({'environment_ids': ['a']}, REGISTERED), 6 + 4 + 1 + 2)
        self.assertEqual(expected_resource_count({'environment_ids': ['a', 'b']}, REGISTERED), 6 + 6 + 2 + 2)

    def test_foundation_permissions_add_one_reference_policy_and_one_per_selection_environment(self):
        fp = {'vpc_id': 'v', 'private_subnet_id': 's', 'allow_mutations': True}
        self.assertEqual(expected_resource_count({'environment_ids': ['a'], 'foundation_permissions': fp}, REGISTERED), 6 + 4 + 1 + 2 + 1)
        self.assertEqual(expected_resource_count({'environment_ids': ['a', 'b'], 'foundation_permissions': fp}, REGISTERED), 6 + 6 + 2 + 3 + 1)
        self.assertEqual(expected_resource_count({'environment_ids': ['a', 'b', 'c'], 'foundation_permissions': fp}, REGISTERED), 6 + 8 + 3 + 4 + 1)

    def test_the_checked_in_config_with_both_environments_gives_the_plan_that_was_applied(self):
        ids = list(load()['environments'])
        fp = {'vpc_id': 'v', 'private_subnet_id': 's', 'allow_mutations': True}
        self.assertEqual(expected_resource_count({'environment_ids': ids, 'foundation_permissions': fp}, load()['environments']), 18)


if __name__ == '__main__':
    unittest.main()

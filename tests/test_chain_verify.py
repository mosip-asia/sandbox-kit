import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from chain_verify import assert_no_changes, bundle_root_for_work, planned_stage


class NoChangePlanTests(unittest.TestCase):
    def test_bundle_root_matches_reviewed_runner_temp_paths(self):
        work = Path('/runner-temp/reference-logs/commands')
        self.assertEqual(bundle_root_for_work(work), Path('/runner-temp/reference'))

    def test_empty_plan_is_no_change(self):
        self.assertEqual(assert_no_changes({}), 0)

    def test_managed_noop_resources_are_allowed(self):
        plan = {'resource_changes': [
            {'mode': 'managed', 'change': {'actions': ['no-op']}},
            {'mode': 'data', 'change': {'actions': ['read']}},
        ]}
        self.assertEqual(assert_no_changes(plan), 1)

    def test_managed_change_is_refused(self):
        for action in (['create'], ['update'], ['delete'], ['delete', 'create']):
            with self.subTest(action=action), self.assertRaisesRegex(ValueError, 'managed changes'):
                assert_no_changes({'resource_changes': [{'mode': 'managed', 'change': {'actions': action}}]})

    def test_selects_stage_review_returned_by_planner(self):
        review = {'plan_json_path': '/tmp/verify-plan.json', 'plan_json_sha256': 'a' * 64}
        self.assertEqual(planned_stage({'mosip': review}, 'mosip'), review)

    def test_rejects_unexpected_planner_stage_mapping(self):
        with self.assertRaisesRegex(ValueError, 'unexpected stage mapping'):
            planned_stage({'platform': {}}, 'mosip')


if __name__ == '__main__':
    unittest.main()

"""Profile selectors resolve from the single configuration without guessing."""
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts/operations'))
import profile_selector
import orchestrator_resume_checkpoint as checkpoint
import workflow_graph


class ProfileSelection(unittest.TestCase):
    def test_choices_resolve_from_profile_and_size_not_deployment_name(self):
        config = {'environments': {'renamed-rdi': {'profile': 'rdi-reference', 'size': 'full'},
                                   'event-blue': {'profile': 'hackathon', 'size': 'small'},
                                   'event-large': {'profile': 'hackathon', 'size': 'full'}}}
        self.assertEqual(profile_selector.resolve('rdi-reference', config), 'renamed-rdi')
        self.assertEqual(profile_selector.resolve('hackathon-small', config), 'event-blue')

    def test_destroy_requires_the_selected_profile_not_an_unrelated_value(self):
        config = {'environments': {'renamed-rdi': {'profile': 'rdi-reference', 'size': 'full'}}}
        self.assertEqual(profile_selector.resolve_request('rdi-reference', config, 'destroy', 'rdi-reference'), 'renamed-rdi')
        for confirmation in ('', 'renamed-rdi', 'hackathon-small'):
            with self.subTest(confirmation=confirmation), self.assertRaises(ValueError):
                profile_selector.resolve_request('rdi-reference', config, 'destroy', confirmation)
        self.assertEqual(profile_selector.resolve_request('rdi-reference', config, 'status', ''), 'renamed-rdi')

    def test_missing_ambiguous_or_invalid_deployments_are_refused(self):
        cases = ({'environments': {}}, {'environments': {'first': {'profile': 'hackathon', 'size': 'small'},
                 'second': {'profile': 'hackathon', 'size': 'small'}}},
                 {'environments': {'bad\nname': {'profile': 'hackathon', 'size': 'small'}}})
        for config in cases:
            with self.subTest(config=config), self.assertRaises(ValueError):
                profile_selector.resolve('hackathon-small', config)
        with self.assertRaises(ValueError):
            profile_selector.resolve('sandboxkit', {'environments': {}})


class HistoricalRunIdentity(unittest.TestCase):
    def test_profile_title_maps_to_the_correct_registered_deployment(self):
        config = {'environments': {'event-blue': {'profile': 'hackathon', 'size': 'small'}}}
        run = {'id': 123456, 'path': '.github/workflows/sandbox-kit-orchestrator.yml',
               'display_title': 'Orchestrator | start | hackathon-small', 'status': 'completed'}
        with mock.patch.object(checkpoint.ke, 'load', return_value=config):
            checkpoint.require_interrupted('event-blue', 'chain-123456', original_run=run, held=False)
            with self.assertRaises(checkpoint.RecoveryRefused):
                checkpoint.require_interrupted('other-event', 'chain-123456', original_run=run, held=False)
            with self.assertRaises(checkpoint.RecoveryRefused):
                checkpoint.require_interrupted('event-blue', 'chain-123456', original_run=run, held=True)

    def test_old_deployment_id_title_remains_valid(self):
        run = {'id': 123456, 'path': '.github/workflows/sandbox-kit-orchestrator.yml',
               'display_title': 'Orchestrator | start | old-rdi', 'status': 'completed'}
        checkpoint.require_interrupted('old-rdi', 'chain-123456', original_run=run, held=False)


class ProfileWorkflow(unittest.TestCase):
    def test_selector_offers_exactly_two_choices_and_every_job_needs_resolution(self):
        path = ROOT / '.github/workflows/sandbox-kit-orchestrator.yml'
        workflow = workflow_graph.load(path)
        inputs = workflow['on']['workflow_dispatch']['inputs']
        self.assertNotIn('environment', inputs)
        self.assertEqual(inputs['profile']['options'], ['rdi-reference', 'hackathon-small'])
        for name, job in workflow['jobs'].items():
            if name == 'resolve_profile':
                continue
            needs = job.get('needs', [])
            if isinstance(needs, str):
                needs = [needs]
            self.assertIn('resolve_profile', needs, name)
            self.assertIn("needs.resolve_profile.result == 'success'", job.get('if', ''), name)

    def test_resolution_failure_cannot_start_any_lifecycle_job(self):
        workflow = workflow_graph.load(ROOT / '.github/workflows/sandbox-kit-orchestrator.yml')
        for operation in ('deploy', 'status', 'verify', 'pause', 'resume', 'destroy'):
            results = workflow_graph.simulate(workflow, {'operation': operation}, outcomes={'resolve_profile': 'failure'})
            self.assertEqual(results['resolve_profile'], 'failure')
            self.assertTrue(all(result == 'skipped' for name, result in results.items() if name != 'resolve_profile'), operation)


if __name__ == '__main__':
    unittest.main()

"""Cancellation inside `start` must still reach teardown: teardown, inventory and release all wait for a successful start, so the environment stayed held. And a cluster
apply that is cancelled or timed out must still record the attempt and keep its diagnostics."""
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
import workflow_graph

ORCHESTRATOR = workflow_graph.load(KIT / '.github/workflows/sandbox-kit-orchestrator.yml')['jobs']


class Release(unittest.TestCase):
    def test_a_start_that_did_not_succeed_releases_its_own_chain_and_only_after_authorization(self):
        job = ORCHESTRATOR['start_release']
        self.assertEqual(job['needs'], ['authorize_start', 'start', 'resolve_profile'])
        self.assertEqual(job['uses'], './.github/workflows/sandbox-kit-chain-abandon.yml')
        self.assertEqual(job['with']['chain_id'], '${{ needs.authorize_start.outputs.authorization_id }}')
        self.assertEqual(' '.join(job['if'].split()),
                         "(always() && needs.authorize_start.result == 'success' && (needs.start.result == 'cancelled' || needs.start.result == 'failure') && "
                         "(inputs.operation != 'deploy' || github.run_attempt == '1')) && needs.resolve_profile.result == 'success'")

    def test_every_workflow_that_starts_a_chain_releases_an_unfinished_start(self):
        found = 0
        for path in (KIT / '.github/workflows').glob('*.yml'):
            jobs = workflow_graph.load(path)['jobs']
            if 'start' in jobs and str(jobs['start'].get('uses', '')).endswith('sandbox-kit-unattended-chain.yml'):
                found += 1
                with self.subTest(path.name):
                    self.assertEqual(jobs['start_release']['needs'], ['authorize_start', 'start', 'resolve_profile'] if path.name == 'sandbox-kit-orchestrator.yml' else ['authorize_start', 'start'])
                    self.assertIn("needs.start.result == 'cancelled'", jobs['start_release']['if'])
            else:
                self.assertNotIn('start_release', jobs, path.name)
        self.assertGreaterEqual(found, 1)      # every shipped caller, including the orchestrator, is checked

    def test_it_never_runs_beside_the_ordinary_release(self):
        # the ordinary release needs the inventory, which needs a successful start
        self.assertIn("needs.start.result == 'success'", ORCHESTRATOR['inventory']['if'])
        self.assertIn("needs.inventory.result == 'success'", ORCHESTRATOR['abandon']['if'])


class CancelledApply(unittest.TestCase):
    def test_a_cancelled_apply_is_recorded_and_diagnosed(self):
        steps = workflow_graph.load(KIT / '.github/workflows/sandbox-kit-chain-cluster-apply.yml')['jobs']
        found = {step['name']: step['if'] for job in steps.values() for step in job.get('steps', [])
                 if step.get('name') in ('Record the attempt as failed', 'Print masked cluster failure tail and retain full output')}
        self.assertEqual(set(found.values()), {"(failure() || cancelled()) && steps.prepare.outcome == 'success'"})
        self.assertEqual(len(found), 2)


    def test_capacity_and_host_applies_record_and_diagnose_a_cancelled_attempt_too(self):
        for name in ('sandbox-kit-chain-capacity-apply.yml', 'sandbox-kit-chain-hosts-apply.yml'):
            jobs = workflow_graph.load(KIT / '.github/workflows' / name)['jobs']
            found = [step['if'] for job in jobs.values() for step in job.get('steps', [])
                     if step.get('name', '').startswith(('Record the attempt as failed', 'Print masked failure tail', 'Print masked host failure tail'))]
            with self.subTest(name):
                self.assertEqual(len(found), 2)
                for condition in found:
                    self.assertTrue(condition.startswith('(failure() || cancelled()) && '), condition)


if __name__ == '__main__':
    unittest.main()

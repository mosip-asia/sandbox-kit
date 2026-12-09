"""The destroy job graph: it shares the teardown, inventory and release jobs with the interrupted-chain teardown, and nothing reaches them after a refused check.

REAL: the workflow files, evaluated by both offline job-condition models (tests/workflow_graph.py, and the stricter ancestor-aware one in
test_reference_orchestrator_graph), and the disposal plan policy. Neither model runs GitHub."""
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
for folder in ('tests', 'scripts/operations', 'scripts/implementation'):
    sys.path.insert(0, str(KIT / folder))

import kit_environments as ke
import test_reference_orchestrator_graph as strict_graph
import workflow_graph

WORKFLOWS = KIT / '.github/workflows'
CONFIG = ke.load()
RDI, HACKATHON = 'sandboxkit', 'hackathon-small'
JOBS = ('destroy_check', 'end_teardown_review', 'end_teardown_plan', 'end_teardown_apply', 'end_inventory', 'end_release')
GATEWAY = 'end_shared_gateway'          # after the release: the shared VPN gateway is stopped when no environment is deployed


class Graph(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = workflow_graph.load(WORKFLOWS / 'sandbox-kit-orchestrator.yml')
        cls.jobs = cls.workflow['jobs']

    def run_graph(self, teardown='true', release='true', fail=None, operation='destroy'):
        outputs = {'destroy_check': {'teardown': teardown, 'release': release}, 'resume_checkpoint': {'mosip_state': 'applied'}}
        return workflow_graph.simulate(self.workflow, {'operation': operation}, outputs, {fail: 'failure'} if fail else {})

    def results(self, **kwargs):
        results = self.run_graph(**kwargs)
        return tuple(results[job] for job in JOBS)

    def test_destroy_runs_its_check_and_the_shared_teardown_inventory_and_release_and_nothing_else(self):
        results = self.run_graph()
        self.assertEqual({job for job, result in results.items() if result != 'skipped'}, set(JOBS) | {'resolve_profile', GATEWAY})

    def test_the_interrupted_chain_teardown_uses_the_same_jobs_after_its_own_checkpoint(self):
        results = self.run_graph(operation='teardown-interrupted-chain')
        self.assertEqual({job for job, result in results.items() if result != 'skipped'}, {'resume_checkpoint', 'resume_verify', 'resolve_profile', GATEWAY} | set(JOBS))
        failed = self.run_graph(operation='teardown-interrupted-chain', fail='end_teardown_apply')
        self.assertEqual((failed['end_inventory'], failed['end_release'], failed[GATEWAY]), ('success', 'skipped', 'skipped'))

    def test_the_gateway_is_stopped_only_after_a_successful_release_and_never_by_another_operation(self):
        self.assertEqual(self.run_graph()[GATEWAY], 'success')
        self.assertEqual(self.run_graph(teardown='false')[GATEWAY], 'success')                    # nothing to tear down, ownership still released
        self.assertEqual(self.run_graph(teardown='false', release='false')[GATEWAY], 'skipped')
        self.assertEqual(self.run_graph(fail='end_release')[GATEWAY], 'skipped')
        self.assertEqual(self.run_graph(fail='destroy_check')[GATEWAY], 'skipped')
        self.assertEqual(self.run_graph(fail=GATEWAY)['end_release'], 'success')                  # a gateway that will not stop leaves the destroy's own result alone
        for operation in ('start', 'status', 'cancel', 'lock-drill', 'resume', 'pause', 'verify'):
            self.assertEqual(self.run_graph(operation=operation, teardown='', release='')[GATEWAY], 'skipped', operation)

    def test_other_operations_reach_no_teardown_of_an_existing_chain(self):
        for operation in ('start', 'status', 'cancel', 'lock-drill', 'resume'):
            self.assertEqual(self.results(operation=operation, teardown='', release=''), ('skipped',) * len(JOBS), operation)

    def test_without_a_teardown_only_the_inventory_and_release_follow(self):
        self.assertEqual(self.results(teardown='false'), ('success', 'skipped', 'skipped', 'skipped', 'success', 'success'))
        self.assertEqual(self.results(teardown='false', release='false'), ('success', 'skipped', 'skipped', 'skipped', 'success', 'skipped'))

    def test_a_failed_check_changes_nothing_further(self):
        self.assertEqual(self.results(fail='destroy_check'), ('failure',) + ('skipped',) * 5)

    def test_the_ancestor_aware_model_agrees_for_a_failed_check_and_failed_teardown_jobs(self):
        """GitHub's implicit success() looks at every ancestor. A failed check must reach no teardown even if it had already written its outputs."""
        outputs = {('destroy_check', 'teardown'): 'true', ('destroy_check', 'release'): 'true'}
        _, order = strict_graph.simulate(self.workflow, {'operation': 'destroy'}, outputs)
        self.assertEqual(set(order), set(JOBS) | {'resolve_profile', GATEWAY})
        self.assertEqual(order[-3:], ['end_inventory', 'end_release', GATEWAY])
        _, order = strict_graph.simulate(self.workflow, {'operation': 'destroy'}, outputs, fail=('destroy_check',))
        self.assertEqual(order, ['resolve_profile', 'destroy_check'])
        for failing in ('end_teardown_review', 'end_teardown_plan', 'end_teardown_apply'):
            _, order = strict_graph.simulate(self.workflow, {'operation': 'destroy'}, outputs, fail=(failing,))
            self.assertNotIn('end_release', order, failing)
            self.assertIn('end_inventory', order, failing)
        for operation in ('status', 'cancel', 'lock-drill', 'resume'):
            _, order = strict_graph.simulate(self.workflow, {'operation': operation}, outputs)
            self.assertFalse(set(JOBS) & set(order), operation)

    def test_a_refused_check_of_either_operation_satisfies_no_entry_condition(self):
        for check in ('failure', 'skipped', 'cancelled'):
            results = {name: 'skipped' for name in self.jobs}
            results.update(destroy_check=check, resume_checkpoint=check)
            outputs = {('destroy_check', 'teardown'): 'true', ('destroy_check', 'release'): 'true'}
            for operation in ('destroy', 'teardown-interrupted-chain'):
                for job in ('end_teardown_review', 'end_inventory'):
                    self.assertFalse(strict_graph.evaluate(str(self.jobs[job]['if']), results, outputs, {'operation': operation}), (job, check, operation))
        results = {name: 'skipped' for name in self.jobs}
        results.update(destroy_check='failure', end_inventory='success')
        outputs = {('destroy_check', 'teardown'): 'false', ('destroy_check', 'release'): 'true'}
        self.assertFalse(strict_graph.evaluate(str(self.jobs['end_release']['if']), results, outputs, {'operation': 'destroy'}))

    def test_ownership_is_released_only_after_a_successful_apply_and_inventory(self):
        for failing in ('end_teardown_review', 'end_teardown_plan', 'end_teardown_apply', 'end_inventory'):
            results = self.run_graph(fail=failing)
            self.assertEqual(results['end_release'], 'skipped', failing)
            if failing != 'end_inventory':
                self.assertEqual(results['end_inventory'], 'success', failing)            # what remains is always listed

    def test_each_shared_job_takes_the_chain_and_authorization_of_whichever_operation_ran(self):
        for job in ('end_teardown_review', 'end_teardown_plan', 'end_teardown_apply', 'end_release'):
            given = self.jobs[job]['with']
            self.assertEqual(given['operation_authorization_id'], '${{ needs.destroy_check.outputs.authorization_id }}', job)    # empty for the interrupted chain
            self.assertEqual(given['chain_id'], "${{ needs.destroy_check.outputs.chain_id || '' }}", job)
            called = workflow_graph.load(WORKFLOWS / Path(self.jobs[job]['uses']).name)
            self.assertTrue(set(given) <= set(called.get('on', called.get('true'))['workflow_call']['inputs']), job)
            self.assertIn('KIT_OPERATION_AUTHORIZATION_ID', json.dumps(called['jobs']), job)

    def test_cancelling_a_destroy_stops_it_while_the_interrupted_rehearsal_still_tears_down(self):
        """GitHub keeps starting `always()` jobs after Cancel. The offline models do not simulate cancellation, so the expression is evaluated with cancelled() true."""
        results = {name: 'success' for name in self.jobs}
        outputs = {('destroy_check', 'teardown'): 'true', ('destroy_check', 'release'): 'true'}
        for job in ('end_teardown_review', 'end_teardown_plan', 'end_teardown_apply', 'end_release'):
            condition = str(self.jobs[job]['if'])
            self.assertIn("(inputs.operation != 'destroy' || !cancelled())", condition, job)
            cancelled = condition.replace('!cancelled()', 'False')
            self.assertFalse(strict_graph.evaluate(cancelled, results, outputs, {'operation': 'destroy'}), job)
            self.assertTrue(strict_graph.evaluate(cancelled, results, outputs, {'operation': 'teardown-interrupted-chain'}), job)
            self.assertTrue(strict_graph.evaluate(condition, results, outputs, {'operation': 'destroy'}), job)

    def test_operations_on_an_existing_deployment_take_turns_and_no_other_run_waits(self):
        group = self.workflow['concurrency']['group']
        self.assertEqual(group, "${{ contains(fromJSON('[\"destroy\",\"teardown-interrupted-chain\",\"pause\",\"resume\",\"verify\"]'), inputs.operation) && format('sandbox-kit-deployment-{0}', github.repository) || format('sandbox-kit-run-{0}', github.run_id) }}")
        self.assertIs(self.workflow['concurrency']['cancel-in-progress'], False)

    def test_no_generated_workflow_carries_a_destroy_or_shared_teardown_job(self):
        for path in WORKFLOWS.glob('sandbox-kit-orchestrator-*.yml'):
            for job in ('destroy_check', 'end_teardown_apply'):
                self.assertNotIn(job, path.read_text(), path.name)


class PausedDisposal(unittest.TestCase):
    def test_the_disposal_policy_accepts_stopped_hosts_it_judges_ownership_not_power(self):
        import reference_runtime
        tags = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': HACKATHON + '-sandbox-kit'}
        row = {'address': 'module.h.aws_instance.host["a"]', 'mode': 'managed', 'type': 'aws_instance',
               'change': {'actions': ['delete'], 'before': {'id': 'i-1', 'instance_state': 'stopped', 'tags_all': tags}}}
        plan = {'errored': False, 'complete': True, 'resource_changes': [row]}
        self.assertEqual(reference_runtime.assert_plan(plan, [row['address']], True, HACKATHON), {'owners': 1, 'disposal': True})


if __name__ == '__main__':
    unittest.main()

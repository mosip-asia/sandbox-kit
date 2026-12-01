"""The chain prepares the artifact cache before any capacity exists, and a failed preparation costs nothing and releases ownership.

The orchestrator is evaluated with GitHub's `needs`, `if` and `always()` rules by the graph simulator the reference chain tests use."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
from test_reference_orchestrator_graph import load, needs_of, simulate, ancestors

CACHE_WORKFLOW = KIT / '.github/workflows/sandbox-kit-artifact-cache.yml'
CAPACITY_AND_AFTER = ('capacity_review', 'capacity_plan', 'capacity_apply', 'hosts_review', 'hosts_deploy', 'hosts_inspect', 'platform_review',
                      'mosip_review', 'verify', 'vpn_journey')


class PrepareGraph(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('ruby'):
            raise unittest.SkipTest('ruby is needed to read the workflow')
        cls.workflow = load()
        cls.jobs = cls.workflow['jobs']

    def run_graph(self, reference, fail=()):
        inputs = {'operation': 'start', 'diagnostic': 'none'}
        outputs = {('authorize_start', 'reference'): 'true' if reference else 'false', ('authorize_start', 'esignet_enabled'): 'false'}
        return simulate(self.workflow, inputs, outputs, fail)

    def test_the_prepare_job_calls_the_cache_workflow_in_populate_mode_after_start_and_before_capacity(self):
        job = self.jobs['artifact_prepare']
        self.assertEqual(job['uses'], './.github/workflows/sandbox-kit-artifact-cache.yml')
        self.assertEqual(job['with']['mode'], 'populate')
        self.assertEqual(needs_of(job), ['start', 'resolve_profile'])
        self.assertIn('artifact_prepare', needs_of(self.jobs['capacity_review']))
        for name in CAPACITY_AND_AFTER:
            self.assertIn('artifact_prepare', ancestors(self.jobs, name), name)

    def test_the_called_workflow_accepts_exactly_what_the_orchestrator_passes(self):
        out = subprocess.run(['ruby', '-ryaml', '-rjson', '-e', 'puts JSON.dump(YAML.load_file(ARGV[0]))', str(CACHE_WORKFLOW)],
                             capture_output=True, text=True, check=True).stdout
        called = json.loads(out)
        declared = called['on']['workflow_call']['inputs']
        passed = self.jobs['artifact_prepare']['with']
        self.assertTrue(set(passed) <= set(declared))
        self.assertTrue(all(declared[name].get('required') or 'default' in declared[name] for name in declared))
        self.assertIn('populate', called['jobs']['cache']['env']['KIT_CACHE_MODE'])
        self.assertNotIn('workflow_dispatch', called['on'])
        self.assertEqual(declared['mode']['type'], 'string')
        self.assertEqual(self.jobs['artifact_prepare']['with']['mode'], 'populate')
        self.assertEqual(called['permissions'], {'contents': 'read', 'id-token': 'write'})   # what a caller must grant

    def test_a_successful_preparation_runs_before_the_first_capacity_job_for_both_profiles(self):
        for reference in (False, True):
            results, order = self.run_graph(reference)
            self.assertEqual(results['artifact_prepare'], 'success')
            self.assertLess(order.index('artifact_prepare'), order.index('capacity_review'))
            self.assertLess(order.index('start'), order.index('artifact_prepare'))

    def test_a_failed_preparation_creates_no_capacity_and_still_inventories_and_releases(self):
        for reference in (False, True):
            results, order = self.run_graph(reference, fail=('artifact_prepare',))
            self.assertEqual(results['artifact_prepare'], 'failure')
            for name in ('capacity_review', 'capacity_plan', 'capacity_apply', 'hosts_review', 'hosts_deploy', 'teardown_review',
                         'teardown_apply', 'platform_review', 'mosip_review', 'verify', 'vpn_journey'):
                self.assertEqual(results[name], 'skipped', name)
            self.assertEqual((results['inventory'], results['abandon'], results['chain_evidence']), ('success',) * 3)
            self.assertLess(order.index('inventory'), order.index('abandon'))

    def test_unattended_chain_prepares_artifacts_after_preflight_before_start_and_credentials(self):
        import workflow_graph
        jobs = workflow_graph.load(KIT / '.github/workflows/sandbox-kit-unattended-chain.yml')['jobs']
        job = jobs['artifact_prepare']
        self.assertEqual(job['uses'], './.github/workflows/sandbox-kit-artifact-cache.yml')
        self.assertEqual(job['with']['mode'], 'populate')
        self.assertEqual(needs_of(job), ['authorize', 'preflight'])
        self.assertIn('artifact_prepare', needs_of(jobs['start']))
        self.assertIn('start', needs_of(jobs['credentials']))
        results, order = simulate({'jobs': jobs}, {'authorization_id': 'chain-1'}, {}, fail=('artifact_prepare',))
        self.assertEqual(results['artifact_prepare'], 'failure')
        self.assertEqual(results['start'], 'skipped')
        self.assertEqual(results['credentials'], 'skipped')
        results, _ = simulate({'jobs': jobs}, {'authorization_id': 'chain-1'}, {}, fail=('preflight',))
        self.assertEqual(results['artifact_prepare'], 'skipped')
        self.assertEqual(results['start'], 'skipped')

    def test_the_prepare_job_does_not_run_for_the_other_operations(self):
        inputs = {'operation': 'status', 'diagnostic': 'none'}
        results, _ = simulate(self.workflow, inputs, {}, ())
        self.assertEqual(results['artifact_prepare'], 'skipped')

    def test_every_workflow_file_parses_as_yaml(self):
        # A colon-space inside an unquoted description once made the cache workflow invalid; GitHub would refuse the whole file.
        for path in sorted((KIT / '.github/workflows').glob('*.yml')):
            result = subprocess.run(['ruby', '-ryaml', '-e', 'YAML.load_file(ARGV[0])', str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, path.name + ': ' + result.stderr[:200])

    def test_the_evidence_record_covers_the_prepare_job(self):
        self.assertIn('artifact_prepare', needs_of(self.jobs['chain_evidence']))
        sys.path.insert(0, str(KIT / 'scripts/operations'))
        sys.path.insert(0, str(KIT / 'scripts/implementation'))
        import chain_evidence
        self.assertEqual(chain_evidence.parse_job('artifact_prepare'), ('capacity', 'artifact-prepare', None))


if __name__ == '__main__':
    unittest.main()

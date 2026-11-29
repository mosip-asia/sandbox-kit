"""The finish's teardown wiring and the inventory's exit status: defects found by an offline rehearsal of the DEV finish (24 Nov 2026) against the held chain."""
import hashlib
from pathlib import Path
import re
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
WORKFLOWS = KIT / '.github/workflows'


def jobs_of(text):
    """{job name: its text} for the top-level `jobs:` block of a workflow file."""
    body = text.split('\njobs:\n', 1)[1]
    parts = re.split(r'(?m)^  ([a-z_0-9]+):\n', body)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}


class FinishTeardownWiring(unittest.TestCase):
    def finish(self):
        return jobs_of((WORKFLOWS / 'sandbox-kit-orchestrator-dev-finish.yml').read_text())

    @unittest.skipUnless((KIT / '.github/workflows/sandbox-kit-orchestrator-dev-finish.yml').is_file(), 'private workflow not shipped')
    def test_the_apply_restores_the_review_the_teardown_plan_validated_not_the_original_capacity_review(self):
        """The apply syncs `reviews/stages/<bundle_sha256>/` and `prepare_bundle_tools` reads every bound source file in it. A finish runs at a newer commit than the deploy,
        so the original capacity review's sources differ (24 of 232 at c5b8778) and the apply died before its claim, leaving the teardown attempt `planned`."""
        jobs = self.finish()
        self.assertIn('bundle_sha256: ${{ needs.teardown_review.outputs.review_sha256 }}', jobs['teardown_apply'])
        self.assertNotIn('needs.check.outputs.bundle_sha256', jobs['teardown_apply'])
        self.assertIn('teardown_review', re.search(r'needs: \[([^\]]*)\]', jobs['teardown_apply'])[1])
        # the teardown review is still rebuilt FROM the original capacity review, and the plan takes the teardown review's digest, which is what the apply now restores too
        self.assertIn('bundle_sha256: ${{ needs.check.outputs.bundle_sha256 }}', jobs['teardown_review'])
        self.assertIn('review_sha256: ${{ needs.teardown_review.outputs.review_sha256 }}', jobs['teardown_plan'])

    @unittest.skipUnless((KIT / '.github/workflows/sandbox-kit-orchestrator-dev-finish.yml').is_file(), 'private workflow not shipped')
    def test_the_generated_finish_and_setup_workflows_are_what_is_committed(self):
        import dev_workflow_build as build
        built = build.build_all()
        for name, text in built.items():
            self.assertEqual((WORKFLOWS / name).read_text(), text, name)

    def test_a_review_whose_bound_source_changed_is_refused_by_the_apply_restore(self):
        """Why the original review cannot be restored at a newer commit."""
        from reference_stages import prepare_bundle_tools
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); root.chmod(0o700)
            source = root / 'source.py'
            source.write_text('v1'); source.chmod(0o600)
            record = {'path': str(source), 'sha256': hashlib.sha256(b'v1').hexdigest(), 'private': True}
            review = {'stages': {'capacity': {'bound_files': [record], 'bootstrap': None}}}
            source.write_text('v2')                                                  # the checkout moved on
            with self.assertRaisesRegex(ValueError, 'failed validation'):
                prepare_bundle_tools(review, root)

    @unittest.skipUnless((KIT / '.github/workflows/sandbox-kit-orchestrator-dev-finish.yml').is_file(), 'private workflow not shipped')
    def test_the_development_setup_declares_itself_so_the_lineage_guard_does_not_refuse_it(self):
        text = (WORKFLOWS / 'sandbox-kit-orchestrator-dev-0-to-n.yml').read_text()
        authorize = jobs_of(text)['authorize_start']
        self.assertIn("KIT_DEV_RECOVERY_LIMIT: '4'", authorize)                      # the normal recovery limit: only the continuation asks for more
        self.assertNotIn('KIT_DEV_RECOVERY_LIMIT', (WORKFLOWS / 'sandbox-kit-orchestrator.yml').read_text())


class ContinuationDiagnosticWiring(unittest.TestCase):
    @unittest.skipUnless((KIT / '.github/workflows/sandbox-kit-orchestrator-dev-finish.yml').is_file(), 'private workflow not shipped')
    def test_the_continuation_gives_the_routing_diagnostic_its_authorization_and_the_diagnostic_accepts_it(self):
        """The diagnostic has a chain gate (stage verify, action inspect); every other gated job of the continuation is given the continuation's authorization id."""
        n1 = jobs_of((WORKFLOWS / 'sandbox-kit-orchestrator-dev-n1-to-end.yml').read_text())
        self.assertIn('continuation_authorization_id: ${{ needs.authorize.outputs.authorization_id }}', n1['routing_diag'])
        diagnostic = (WORKFLOWS / 'sandbox-kit-chain-net-diagnostic.yml').read_text()
        self.assertIn('continuation_authorization_id:', diagnostic.split('jobs:', 1)[0])
        self.assertIn('KIT_CONTINUATION_AUTHORIZATION_ID: ${{ inputs.continuation_authorization_id }}', diagnostic)
        # the input is optional with an empty default, so the normal orchestrator's calls are unchanged
        block = diagnostic.split('continuation_authorization_id:', 1)[1].split('\n\n', 1)[0]
        self.assertIn('required: false', block)
        self.assertIn('default: ""', block)
        normal = jobs_of((WORKFLOWS / 'sandbox-kit-orchestrator.yml').read_text())
        self.assertNotIn('continuation_authorization_id', normal['routing_diag'])


class PublicDestroyWiring(unittest.TestCase):
    def test_destroy_binds_review_plan_and_apply_before_inventory(self):
        jobs = jobs_of((WORKFLOWS / 'sandbox-kit-orchestrator.yml').read_text())
        review, plan, apply = (jobs[name] for name in ('end_teardown_review', 'end_teardown_plan', 'end_teardown_apply'))
        self.assertIn('needs.destroy_check.outputs.bundle_sha256', review)
        self.assertIn('needs.end_teardown_review.outputs.review_sha256', plan)
        self.assertIn('needs.end_teardown_review.outputs.review_sha256', apply)
        self.assertIn('needs.end_teardown_plan.outputs.review_sha256', apply)
        self.assertIn('end_teardown_apply', jobs['end_inventory'])
        self.assertIn('needs.end_teardown_apply.result', jobs['end_release'])
        self.assertIn('needs.end_inventory.result', jobs['end_release'])


class PipelineExitStatus(unittest.TestCase):
    def test_no_workflow_step_pipes_to_tee_without_pipefail(self):
        """Found offline: the inventory step ran `aws_inventory.py | tee` with no `shell:`, whose default `bash -e` has no pipefail, so the step's status was tee's. It reported
        success with 11 instances running (finish run 45343145384) and the abandon gate was never gated by it."""
        offenders = []
        for workflow in sorted(WORKFLOWS.glob('*.yml')):
            for step in re.split(r'(?m)^      - ', workflow.read_text())[1:]:
                if re.search(r'(?m)^\s+run:', step) and re.search(r'\|\s*tee\b', step) and not ('shell: bash' in step or 'pipefail' in step):
                    offenders.append(workflow.name + ': ' + step.split('\n')[0][:70])
        self.assertEqual(offenders, [])

    def test_the_inventory_step_uses_bash_so_pipefail_is_on(self):
        text = (WORKFLOWS / 'sandbox-kit-inventory.yml').read_text()
        step = text.split('- name: Read-only inventory of what the environment owns', 1)[1].split('- name:', 1)[0]
        self.assertIn('shell: bash', step)
        self.assertIn('aws_inventory.py', step)


if __name__ == '__main__':
    unittest.main()

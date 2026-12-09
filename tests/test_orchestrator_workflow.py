"""The orchestrator exposes read-only status and keeps start and interrupted-chain teardown gated."""
from pathlib import Path
import unittest

KIT = Path(__file__).resolve().parents[1]
WORKFLOW = KIT / '.github/workflows/sandbox-kit-orchestrator.yml'
STANDALONE = KIT / '.github/workflows/sandbox-kit-chain-preflight.yml'
UNATTENDED = KIT / '.github/workflows/sandbox-kit-unattended-chain.yml'


def normalize(text):
    # These assertions cover the legacy lifecycle graph. The profile selector
    # and its fail-closed guard have separate graph and mapping tests.
    import sys
    sys.path.insert(0, str(KIT / 'scripts/operations'))
    from dev_workflow_build import without_profile_resolution
    return without_profile_resolution(text).replace(', resolve_profile]', ']').replace('needs: [authorize_start]', 'needs: authorize_start')


class OrchestratorWorkflowTests(unittest.TestCase):
    def test_dispatch_routes_status_to_reader_and_start_through_authorized_chain(self):
        text = normalize(WORKFLOW.read_text())
        for operation in ('deploy', 'status', 'pause', 'resume', 'verify', 'destroy'):
            self.assertIn('          - ' + operation + '\n', text)
        self.assertIn('contents: read', text)
        self.assertIn('id-token: write', text)
        self.assertIn('uses: ./.github/workflows/sandbox-kit-unattended-chain.yml', text)
        self.assertIn('environment: ${{ inputs.environment }}', text)
        self.assertIn('secrets: inherit', text)
        self.assertIn('uses: ./.github/workflows/sandbox-kit-unattended-chain.yml', text)
        self.assertIn('concurrency:', text)
        self.assertIn('cancel-in-progress: false', text)
        self.assertNotIn('concurrency:', STANDALONE.read_text())
        self.assertIn("if: inputs.operation == 'status'", text)
        self.assertIn('chain_status.py', text)
        self.assertIn("if: inputs.operation == 'cancel'", text)
        self.assertIn('chain_cancel.py', text)
        self.assertIn('actions: write', text)
        self.assertIn('configure-aws-credentials', text)
        self.assertIn("if: inputs.operation == 'start'", text)
        self.assertIn('authorization_id: ${{ needs.authorize_start.outputs.authorization_id }}', text)

    def test_start_and_interrupted_chain_teardown_use_authorized_live_workflows_and_cleanup(self):
        text = normalize(WORKFLOW.read_text())
        start = text.split('  start:\n', 1)[1].split('  capacity_review:\n', 1)[0]
        self.assertIn('needs: [authorize_start, shared_document, shared_gateway_start, tls_prepare]', start)
        self.assertIn('uses: ./.github/workflows/sandbox-kit-unattended-chain.yml', start)
        self.assertIn('authorization_id: ${{ needs.authorize_start.outputs.authorization_id }}', start)
        self.assertIn('  resume_checkpoint:', text)
        self.assertIn("status.get('ownership') != 'held'", text)
        self.assertIn('  resume_verify:', text)
        self.assertIn('  end_teardown_apply:', text)
        self.assertIn('  end_inventory:', text)
        self.assertIn('  end_release:', text)

    def test_initial_browser_start_persists_scope_before_read_only_preflight(self):
        text = UNATTENDED.read_text()
        self.assertIn('  authorize:', text)
        self.assertIn('chain_authorization_dispatch.py', text)
        self.assertIn('needs: authorize', text)
        self.assertIn('authorization_id: ${{ needs.authorize.outputs.authorization_id }}', text)
        self.assertIn('lifecycle_scope: ${{ inputs.lifecycle_scope }}', text)
        self.assertIn('No plans were created and no stage was dispatched or applied.', text)
        self.assertNotIn('approve-review', text)


if __name__ == '__main__':
    unittest.main()

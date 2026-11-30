"""The browser orchestrator runs the chain-gated eSignet journey before lifecycle actions."""
from pathlib import Path
import re
import unittest

KIT = Path(__file__).resolve().parents[1]


class EsignetOrchestratorTests(unittest.TestCase):
    def test_reference_stage_is_reusable_and_accepts_gated_fresh_groups(self):
        text = (KIT / '.github/workflows/sandbox-kit-reference-stages.yml').read_text()
        self.assertIn('workflow_call:', text)
        orchestrator = (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text()
        self.assertIn('esignet-fresh:core', orchestrator)
        self.assertIn("needs.authorize_start.outputs.esignet_enabled == 'true'", orchestrator)
        self.assertIn("startsWith(inputs.recipe, 'esignet-fresh:final')", text)
        self.assertIn("'chain_gate.py'", (KIT / 'scripts/operations/stage_chain.py').read_text())
        self.assertIn("'chain_plan_evidence.py'", (KIT / 'scripts/operations/stage_chain.py').read_text())

    def test_orchestrator_splits_capability_and_journey_into_credential_scoped_groups(self):
        text = (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text()
        for group, offset in (('core', '0'), ('bootstrap', '100'), ('services', '200'), ('final', '300')):
            job = re.search(r'(?ms)^  esignet_' + group + r':\n(.*?)(?=^  [a-z_]+:|\Z)', text)
            self.assertIsNotNone(job)
            self.assertIn('recipe: esignet-fresh:' + group, job.group(1))
            self.assertIn("step_offset: '" + offset + "'", job.group(1))
            self.assertIn('uses: ./.github/workflows/sandbox-kit-reference-stages.yml', job.group(1))
            self.assertIn('secrets: inherit', job.group(1))
        self.assertIn('outputs.compiler_review', text)
        self.assertIn('outputs.compile_run', text)
        self.assertIn('timeout-minutes: 115', (KIT / '.github/workflows/sandbox-kit-reference-stages.yml').read_text())
        pause = re.search(r'(?ms)^  pause_review:\n(.*?)(?=^  [a-z_]+:|\Z)', text).group(1)
        self.assertIn('verify, resolve_profile]', pause)
        self.assertNotIn('esignet_services', pause)
        final = re.search(r'(?ms)^  esignet_final:\n(.*?)(?=^  [a-z_]+:|\Z)', text).group(1)
        self.assertIn('resume_apply', final)
        teardown = re.search(r'(?ms)^  teardown_review:\n(.*?)(?=^  [a-z_]+:|\Z)', text).group(1)
        inventory = re.search(r'(?ms)^  inventory:\n(.*?)(?=^  [a-z_]+:|\Z)', text).group(1)
        for job in (pause, teardown, inventory):
            for group in ('esignet_core', 'esignet_bootstrap', 'esignet_services', 'esignet_final'):
                self.assertNotIn(group, job)
        vpn = re.search(r'(?ms)^  vpn_journey:\n(.*?)(?=^  [a-z_]+:|\Z)', text).group(1)
        self.assertIn('resume_apply', vpn)
        for group in ('esignet_core', 'esignet_bootstrap', 'esignet_services', 'esignet_final'):
            self.assertNotIn(group, vpn)
        self.assertIn('vpn_journey', teardown)
        self.assertIn('vpn_journey', inventory)

    def test_optional_esignet_failure_cannot_skip_pause_resume_or_teardown(self):
        text = (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text()
        for name in ('pause_review', 'pause_plan', 'pause_apply', 'resume_review', 'resume_plan', 'resume_apply',
                     'teardown_review', 'teardown_plan', 'teardown_apply', 'inventory'):
            job = re.search(r'(?ms)^  ' + name + r':\n(.*?)(?=^  [a-z_]+:|\Z)', text).group(1)
            self.assertNotRegex(job, r'\besignet_(?:core|bootstrap|services|final)\b', name)
        teardown = re.search(r'(?ms)^  teardown_review:\n(.*?)(?=^  [a-z_]+:|\Z)', text).group(1)
        inventory = re.search(r'(?ms)^  inventory:\n(.*?)(?=^  [a-z_]+:|\Z)', text).group(1)
        self.assertIn('always()', teardown)
        self.assertIn('always()', inventory)
        journey = (KIT / '.github/workflows/sandbox-kit-chain-small-vpn-journey.yml').read_text()
        self.assertIn("--stage vpn-journey --action journey", journey)
        self.assertIn('small_vpn_journey.py', journey)


if __name__ == '__main__':
    unittest.main()

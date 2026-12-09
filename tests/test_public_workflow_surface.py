"""The public operator surface and reusable lifecycle dependencies stay complete."""
from pathlib import Path
import subprocess
import sys
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / '.github/workflows'


class PublicWorkflowSurface(unittest.TestCase):
    def test_manual_entrypoints_are_limited_to_operator_operations(self):
        dispatched = {p.name for p in WORKFLOWS.glob('*.yml') if re.search(r'(?m)^  workflow_dispatch:', p.read_text())}
        self.assertEqual(dispatched, {
            'sandbox-kit-orchestrator.yml', 'sandbox-kit-personal-vpn.yml',
            'sandbox-kit-app-update.yml',
            'sandbox-kit-shared-gateway-control.yml',        # start or stop the shared VPN gateway by hand: the way back when the stop after a destroy failed
        })

    def test_lifecycle_exposes_only_the_requested_operations(self):
        workflow = (WORKFLOWS / 'sandbox-kit-orchestrator.yml').read_text()
        options = workflow.split('      operation:\n', 1)[1].split('      profile:\n', 1)[0]
        self.assertEqual(re.findall(r'(?m)^          - ([a-z-]+)$', options),
                         ['deploy', 'status', 'verify', 'pause', 'resume', 'destroy'])

    def test_deploy_prepares_tls_before_start(self):
        workflow = (WORKFLOWS / 'sandbox-kit-orchestrator.yml').read_text()
        tls = workflow.split('  tls_prepare:\n', 1)[1].split('  start:\n', 1)[0]
        self.assertIn('sandbox-kit-tls-issue.yml', tls)
        self.assertIn('server: production', tls)
        self.assertIn('secrets: inherit', tls)
        self.assertIn('needs: [authorize_start, shared_document, shared_gateway_start, tls_prepare, resolve_profile]', workflow)
        issuer = (WORKFLOWS / 'sandbox-kit-tls-issue.yml').read_text()
        self.assertIn('  workflow_call:', issuer)
        self.assertNotIn('  workflow_dispatch:', issuer)

    def test_tls_preparation_accepts_a_complete_supplied_pair_or_acme(self):
        sys.path.insert(0, str(ROOT / 'scripts/operations'))
        import tls_issue_runner
        default = lambda: (b'acme-cert', b'acme-key')
        issue, supplied = tls_issue_runner.certificate_source({}, default)
        self.assertFalse(supplied)
        self.assertEqual(issue(), (b'acme-cert', b'acme-key'))
        issue, supplied = tls_issue_runner.certificate_source({'TLS_CERT': 'cert', 'TLS_KEY': 'key'}, default)
        self.assertTrue(supplied)
        self.assertEqual(issue(), (b'cert', b'key'))
        with self.assertRaises(tls_issue_runner.tls_store.TlsRefused):
            tls_issue_runner.certificate_source({'TLS_CERT': 'cert'}, default)

    def test_synthetic_configuration_is_confined_to_test_jobs(self):
        workflow = (WORKFLOWS / 'sandbox-kit-reference-stages.yml').read_text()
        rehearsal, reviewed = workflow.split('  reviewed-stage:\n', 1)
        synthetic = 'cp tests/fixtures/synthetic-kit-config.json sandbox-kit.config.json'
        self.assertIn(synthetic, rehearsal)
        self.assertLess(rehearsal.index('Validate registered environment without AWS'), rehearsal.index(synthetic))
        self.assertNotIn(synthetic, reviewed)
        ci = (WORKFLOWS / 'sandbox-kit-ci.yml').read_text()
        self.assertIn('public_ci_checks.py --group unit', ci)
        self.assertIn('public_ci_checks.py --group terraform', ci)
        checks = (ROOT / 'scripts/implementation/public_ci_checks.py').read_text()
        self.assertIn("root / 'tests/fixtures/synthetic-kit-config.json'", checks)

    def test_legacy_stage_driver_points_to_lifecycle(self):
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/operations/reference_chain.py')],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('use the Sandbox Kit lifecycle workflow', result.stderr)

    def test_every_local_reusable_workflow_exists(self):
        for path in WORKFLOWS.glob('*.yml'):
            for name in re.findall(r'uses:\s*\./\.github/workflows/([^\s]+)', path.read_text()):
                with self.subTest(caller=path.name, dependency=name):
                    self.assertTrue((WORKFLOWS / name).is_file())


if __name__ == '__main__': unittest.main()

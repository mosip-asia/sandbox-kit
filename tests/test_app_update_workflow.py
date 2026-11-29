"""Public application update is limited to a retained environment and pinned images."""
from pathlib import Path
import os
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]


class AppUpdateWorkflow(unittest.TestCase):
    def test_update_reuses_the_guarded_application_implementation(self):
        workflow = (ROOT / '.github/workflows/sandbox-kit-app-update.yml').read_text()
        self.assertIn('scripts/operations/app_run_precheck.py', workflow)
        self.assertIn('needs: precheck', workflow)
        self.assertEqual(workflow.count('queue: max'), 1)
        self.assertIn('scripts/operations/with_guard.py', workflow)
        self.assertIn('scripts/diagnostics/app_register_id.py', workflow)
        self.assertIn('^sha256:[0-9a-f]{64}$', workflow)
        self.assertIn('verify-authorized-actor', workflow)
        self.assertIn('^(check|deploy|rollback|status)$', workflow)
        self.assertNotIn('  rehearse:', workflow)

    def test_summary_exposes_only_a_fixed_result_even_with_untrusted_response_fields(self):
        workflow = (ROOT / '.github/workflows/sandbox-kit-app-update.yml').read_text()
        snippet = workflow.split("          RESULT_FILE=", 1)[1].split("          PYCODE", 1)[0]
        python = textwrap.dedent(snippet.split("<<'PYCODE'\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output.json'
            summary = Path(directory) / 'summary.md'
            output.write_text('Guard acquired\n{"result":"deployed","sensitive":"private value"}\nGuard released\n')
            env = dict(os.environ, RESULT_FILE=str(output), GITHUB_STEP_SUMMARY=str(summary))
            run = subprocess.run(['python3', '-c', python], env=env, capture_output=True, text=True, check=True)
            self.assertIn('deployed', run.stdout)
            self.assertNotIn('private value', run.stdout + run.stderr + summary.read_text())
            output.write_text('{"result":"private value"}')
            run = subprocess.run(['python3', '-c', python], env=env, capture_output=True, text=True, check=True)
            self.assertIn('unavailable', run.stdout)
            self.assertNotIn('private value', run.stdout + run.stderr + summary.read_text())

    def test_precheck_refuses_a_live_deploy_or_another_update(self):
        import sys
        sys.path.insert(0, str(ROOT / 'scripts/operations'))
        import app_run_precheck
        for path in ('.github/workflows/sandbox-kit-orchestrator.yml',
                     '.github/workflows/sandbox-kit-orchestrator-dev-0-to-n.yml',
                     '.github/workflows/sandbox-kit-app-update.yml',
                     '.github/workflows/sandbox-kit-shared-base.yml'):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'deployment or app update'):
                app_run_precheck.check([{'id': 22, 'path': path, 'status': 'in_progress'}], 21)
        app_run_precheck.check([{'id': 21, 'path': '.github/workflows/sandbox-kit-app-update.yml', 'status': 'in_progress'},
                                {'id': 23, 'path': '.github/workflows/ci.yml', 'status': 'in_progress'}], 21)

    def test_a_paused_or_incomplete_environment_is_refused_before_connecting(self):
        import sys
        sys.path.insert(0, str(ROOT / 'scripts/operations'))
        import app_run_precheck
        with self.assertRaisesRegex(ValueError, 'paused.*Resume'):
            app_run_precheck.check_power(['stopped', 'stopped'])
        for states in ([], ['running', 'stopped'], ['pending']):
            with self.subTest(states=states), self.assertRaisesRegex(ValueError, 'not all running'):
                app_run_precheck.check_power(states)
        app_run_precheck.check_power(['running', 'running'])

    def test_application_checks_the_active_owner_and_pinned_repository(self):
        import sys
        sys.path.insert(0, str(ROOT / 'scripts/diagnostics'))
        import app_register_id as app
        self.assertIn('held_environment(', (ROOT / 'scripts/diagnostics/app_register_id.py').read_text())
        self.assertIn('require_owner(', (ROOT / 'scripts/diagnostics/app_register_id.py').read_text())
        manifest = app.pin()
        with self.assertRaises(app.Refused):
            app.image_digest(manifest, 'latest')
        self.assertEqual(app.image_digest(manifest, 'sha256:' + 'a' * 64), 'sha256:' + 'a' * 64)

if __name__ == '__main__':
    unittest.main()

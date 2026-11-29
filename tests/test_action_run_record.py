"""Public input redaction and failure timing, without cloud calls."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/operations/action_run_record.py'


class ActionRunRecord(unittest.TestCase):
    def test_private_and_malformed_inputs_never_enter_public_records(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            env = dict(os.environ, KIT_RUN_INPUTS=json.dumps({'phase': 'deploy', 'password': 'private-fixture',
                       'environment': 'bad\n::warning::injected'}), GITHUB_STEP_SUMMARY=str(root/'summary'))
            result = subprocess.run([sys.executable, str(SCRIPT), 'start', '--output', str(root/'run.json'),
                                     '--state', str(root/'clock.json')], env=env, capture_output=True, text=True, check=True)
            public = result.stdout + (root/'summary').read_text() + (root/'run.json').read_text()
            self.assertNotIn('private-fixture', public)
            self.assertNotIn('::warning::injected', public)
            self.assertEqual(json.loads((root/'run.json').read_text())['inputs']['phase'], 'deploy')

    def test_failed_operation_records_duration_and_preserves_exit_code(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)/'operation.json'
            result = subprocess.run([sys.executable, str(SCRIPT), 'measure', '--output', str(output),
                                     '--label', 'foundation-deploy', '--', sys.executable, '-c', 'raise SystemExit(7)'],
                                    env=dict(os.environ, GITHUB_STEP_SUMMARY=''), capture_output=True)
            self.assertEqual(result.returncode, 7)
            value = json.loads(output.read_text())
            self.assertEqual(value['exit_code'], 7)
            self.assertGreaterEqual(value['duration_seconds'], 0)
            self.assertIn('completed_at_utc', value)

    def test_finish_without_initialization_reports_omitted_timing(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run([sys.executable, str(SCRIPT), 'finish', '--output', str(root/'missing.json'),
                            '--state', str(root/'missing-clock.json')],
                           env=dict(os.environ, GITHUB_STEP_SUMMARY=str(root/'summary')), check=True)
            self.assertIn('Timing omitted', (root/'summary').read_text())

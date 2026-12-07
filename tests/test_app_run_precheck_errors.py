import io
import os
import sys
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
import app_run_precheck as precheck


class PrecheckErrorTest(unittest.TestCase):
    def run_main(self, listing):
        env = {'GITHUB_RUN_ID': '1', 'GITHUB_REPOSITORY': 'o/r'}
        config = {'github': {'repository': 'o/r'}, 'environments': {}}
        collectors = mock.Mock()
        collectors.return_value.list_runs = listing
        err = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(precheck.ke, 'load', return_value=config), \
                mock.patch.object(precheck.deployment_store, '_Collectors', collectors), redirect_stderr(err):
            code = precheck.main([])
        return code, err.getvalue()

    def test_unexpected_error_names_stage_and_type(self):
        def boom():
            raise RuntimeError('HTTP 502 from the API')
        code, text = self.run_main(boom)
        self.assertEqual(code, 1)
        self.assertIn('listing the workflow runs (RuntimeError: HTTP 502 from the API)', text)

    def test_power_state_failure_names_its_stage(self):
        env = {'GITHUB_RUN_ID': '1', 'GITHUB_REPOSITORY': 'o/r'}
        config = {'github': {'repository': 'o/r'}, 'environments': {'e': {}}}
        collectors = mock.Mock()
        collectors.return_value.list_runs = lambda: []
        reader = mock.Mock(side_effect=RuntimeError('The instance states could not be read'))
        err = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(precheck.ke, 'load', return_value=config), \
                mock.patch.object(precheck.deployment_store, '_Collectors', collectors), \
                mock.patch.object(precheck.deployment_lifecycle, 'instance_reader', return_value=reader), redirect_stderr(err):
            code = precheck.main(['--environment', 'e', '--require-running'])
        self.assertEqual(code, 1)
        self.assertIn('while reading the host power state (RuntimeError: The instance states could not be read)', err.getvalue())

    def test_long_message_is_cut(self):
        def boom():
            raise RuntimeError('x' * 1000)
        _, text = self.run_main(boom)
        self.assertIn('RuntimeError: ' + 'x' * 300 + ')', text)

    def test_account_ids_and_arns_are_masked(self):
        def boom():
            raise RuntimeError('denied for arn:aws:iam::999900001111:role/x in account 999900001111')
        _, text = self.run_main(boom)
        self.assertNotIn('999900001111', text)
        self.assertIn('arn:***', text)

    def test_refusal_text_is_unchanged(self):
        code, text = self.run_main(lambda: [{'id': 2, 'path': '.github/workflows/sandbox-kit-orchestrator.yml@main'}])
        self.assertEqual(code, 1)
        self.assertIn('A deployment or app update is running or waiting.', text)
        self.assertNotIn('Could not check', text)


if __name__ == '__main__':
    unittest.main()

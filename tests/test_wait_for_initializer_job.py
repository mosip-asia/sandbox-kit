"""The generic initializer gate polls status before Terraform snapshots it."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import wait_for_initializer_job as waiter


class WaitForInitializerJobTests(unittest.TestCase):
    def test_retries_until_job_succeeded(self):
        states = [
            {'spec': {'completions': 1}, 'status': {}},
            {'spec': {'completions': 1}, 'status': {'succeeded': 1}},
        ]
        run = Mock(side_effect=lambda *a, **k: type('Result', (), {
            'returncode': 0, 'stdout': json.dumps(states.pop(0))})())
        sleep = Mock()
        waiter.wait_for_job('kubectl', 'main.kubeconfig', 'keymanager', 'init',
                            timeout=30, interval=5, run=run, sleep=sleep,
                            clock=Mock(side_effect=[0, 0, 1]))
        self.assertEqual(run.call_count, 2)
        self.assertEqual(sleep.call_args.args, (5,))
        self.assertIn('get', run.call_args.args[0])

    def test_fails_immediately_on_failed_condition(self):
        run = Mock(return_value=type('Result', (), {'returncode': 0, 'stdout': json.dumps({
            'spec': {'completions': 1}, 'status': {'conditions': [
                {'type': 'Failed', 'status': 'True'}]}})})())
        with self.assertRaisesRegex(RuntimeError, 'Failed=True'):
            waiter.wait_for_job('kubectl', 'main.kubeconfig', 'any-namespace', 'any-job',
                                run=run, sleep=Mock(), clock=Mock(return_value=0))
        self.assertEqual(run.call_count, 1)

    def test_timeout_is_bounded(self):
        run = Mock(return_value=type('Result', (), {'returncode': 0, 'stdout':
                         '{"spec":{"completions":1},"status":{}}'})())
        clock = Mock(side_effect=[0, 0, 2])
        with self.assertRaisesRegex(TimeoutError, '2 seconds'):
            waiter.wait_for_job('kubectl', 'main.kubeconfig', 'ns', 'job', timeout=2,
                                interval=5, run=run, sleep=Mock(), clock=clock)
        self.assertEqual(run.call_count, 2)


if __name__ == '__main__':
    unittest.main()

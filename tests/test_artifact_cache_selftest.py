"""The live self-test of the cache write rules, run offline against the emulated `aws s3api` and through the real runner."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import artifact_cache_runner as cache_runner
import artifact_cache_selftest as selftest
import chain_store_aws_cli as cli
import test_artifact_cache_cli_adapter as adapter

BUCKET, ACCOUNT, KMS, ENV = 'bucket', '123456789012', adapter.KMS, 'sandboxkit'


class SelfAws(adapter.Aws):
    """The deployed policy as modelled by the IAM simulation: unconditional writes and deletes are explicitly denied."""
    def __init__(self, *, allow_unconditional=False, allow_delete=False, stale_if_match_wins=False):
        super().__init__()
        self.allow_unconditional, self.allow_delete, self.stale_wins = allow_unconditional, allow_delete, stale_if_match_wins

    def __call__(self, command, **kw):
        args = command[command.index('s3api') + 1:]
        if args[0] == 'delete-object':
            self.commands.append(list(command))
            return self.ok({}) if self.allow_delete else self.error('AccessDenied', 'DeleteObject')
        if args[0] == 'put-object' and '--if-match' not in args and '--if-none-match' not in args:
            self.commands.append(list(command))
            return self.ok({'ETag': '"x"'}) if self.allow_unconditional else self.error('AccessDenied', 'PutObject')
        if args[0] == 'put-object' and self.stale_wins and '--if-match' in args:
            command[command.index('--if-match') + 1] = self.history[command[command.index('--key') + 1]][-1][0]   # as if the condition were ignored
        return super().__call__(command, **kw)


def run(aws, run_id='123-1'):
    return selftest.run(cli.ChainStoreAwsCli('ap-south-1', run=aws), BUCKET, ACCOUNT, KMS, ENV, run_id, cli_version='aws-cli/2.x')


class SelfTest(unittest.TestCase):
    def test_the_expected_behaviour_passes_and_reports_only_fixed_outcomes(self):
        aws = SelfAws()
        seen = run(aws)
        self.assertEqual((seen['create'], seen['replace_over_current_etag']), (None, None))
        self.assertEqual((seen['create_again'], seen['replace_over_stale_etag']), ('PreconditionFailed', 'PreconditionFailed'))
        self.assertEqual((seen['unconditional_write'], seen['delete'], seen['read_missing_key']), ('AccessDenied',) * 3)
        self.assertEqual(seen['replace_missing_key'], 'NoSuchKey')
        self.assertEqual((seen['etag_changed'], seen['replaced_bytes_read_back'], seen['versions_listed'], seen['listing_complete']), (True, True, 2, True))
        text = json.dumps(seen)
        for forbidden in ('secret-bucket', 'secret-key', 'environments/', 'bucket'):
            self.assertNotIn(forbidden, text)

    def test_it_writes_only_under_the_selftest_prefix_and_with_the_expected_conditions(self):
        aws = SelfAws()
        run(aws)
        for command in aws.commands:
            if 'put-object' in command or 'delete-object' in command:
                self.assertIn('/cache/selftest/123-1', command[command.index('--key') + 1])      # the probe and its absent sibling only

    def test_a_policy_that_accepts_an_unconditional_write_fails_the_test(self):
        with self.assertRaises(selftest.SelfTestFailure) as caught:
            run(SelfAws(allow_unconditional=True))
        self.assertEqual(caught.exception.step, 'unconditional_write')

    def test_a_probe_the_client_rejects_before_it_reaches_the_policy_is_not_a_pass(self):
        class Rejects(SelfAws):
            def __call__(self, command, **kw):
                args = command[command.index('s3api') + 1:]
                if args[0] == 'put-object' and '--if-match' not in args and '--if-none-match' not in args:
                    return subprocess.CompletedProcess([], 252, b'', b'Parameter validation failed: Invalid type for parameter Body')
                return super().__call__(command, **kw)
        with self.assertRaises(selftest.SelfTestFailure) as caught:
            run(Rejects())
        self.assertEqual(caught.exception.step, 'unconditional_write')

    def test_the_unconditional_probe_sends_a_real_body_file(self):
        aws = SelfAws()
        run(aws)
        probes = [c for c in aws.commands if 'put-object' in c and '--if-match' not in c and '--if-none-match' not in c]
        self.assertEqual(len(probes), 1)
        self.assertNotEqual(probes[0][probes[0].index('--body') + 1], '/dev/null')

    def test_a_policy_that_accepts_a_delete_fails_the_test(self):
        with self.assertRaises(selftest.SelfTestFailure) as caught:
            run(SelfAws(allow_delete=True))
        self.assertEqual(caught.exception.step, 'delete')

    def test_a_store_that_ignores_the_etag_condition_fails_the_test(self):
        with self.assertRaises(selftest.SelfTestFailure) as caught:
            run(SelfAws(stale_if_match_wins=True))
        self.assertEqual(caught.exception.step, 'replace_over_stale_etag')

    def test_a_run_identifier_that_is_not_numeric_is_refused(self):
        for bad in ('', 'abc', '1/../2', '12345678901234567890123'):
            with self.assertRaises(ValueError):
                run(SelfAws(), bad)

    def test_the_runner_mode_prints_the_observations_and_refuses_on_a_failed_step(self):
        for aws, code in ((SelfAws(), 0), (SelfAws(allow_delete=True), 2)):
            out, err = io.StringIO(), io.StringIO()
            env = {'GITHUB_ACTIONS': 'true', 'GITHUB_REPOSITORY': 'o/r', 'GITHUB_REF': 'refs/heads/main', 'GITHUB_RUN_ID': '77', 'GITHUB_RUN_ATTEMPT': '1'}
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(cache_runner.runner, '_protected_store', return_value=({'account': ACCOUNT, 'region': 'ap-south-1'}, BUCKET, KMS)), \
                    mock.patch.object(cache_runner.chain_store_aws_cli, 'ChainStoreAwsCli', return_value=cli.ChainStoreAwsCli('ap-south-1', run=aws)), \
                    mock.patch.object(cache_runner.artifact_cache_selftest.subprocess if hasattr(cache_runner.artifact_cache_selftest, 'subprocess') else subprocess, 'run',
                                      return_value=subprocess.CompletedProcess([], 0, 'aws-cli/2.99 Python/3 Linux', '')), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    cache_runner.main(['--environment', ENV, '--mode', 'selftest'])
                    result = 0
                except SystemExit as exit_:
                    result = exit_.code
            self.assertEqual(result, code, err.getvalue())
            if code == 0:
                self.assertEqual(json.loads(out.getvalue())['aws_cli'], 'aws-cli/2.99')
            else:
                self.assertIn('self-test failed closed at delete', err.getvalue())

    def test_the_workflow_offers_the_mode_and_the_orchestrator_never_uses_it(self):
        text = (KIT / '.github/workflows/sandbox-kit-artifact-cache.yml').read_text()
        self.assertIn('workflow_call:', text)
        self.assertIn("choices=('populate', 'verify', 'selftest')", (KIT / 'scripts/operations/artifact_cache_runner.py').read_text())
        self.assertNotIn('selftest', (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text())


if __name__ == '__main__':
    unittest.main()

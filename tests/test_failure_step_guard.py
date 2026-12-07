"""The failure diagnostics and the environment guard: two cases kept apart.

1. Local stage logs the failed run already wrote are ALWAYS collected, printed and retained, with or without the guard.
2. Live cluster reads (workload status, Istio routes) are made only while the guard is held (the existing guarded command runner enforces it); without it they are not
   attempted, the output says so, and nothing waits for or takes the guard. The failure steps are time-bounded so they cannot delay the teardown jobs.

REAL: the cluster apply step's own text run in bash; cluster_phase_diagnostics.main with and without KIT_OPERATION_GUARD, in both modes of allow_sensitive_debug_logs.
SIMULATED: with_guard.py and cluster_phase_diagnostics.py stand-ins for the step test, the live collector and the protected store for the main tests."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import cluster_phase_diagnostics as cpd
import credential_redaction
import kit_environments as ke


class GuardOccupied(unittest.TestCase):
    """The cluster apply's failure step runs its diagnostics under the environment guard. The real step text is run here against stand-in scripts: with_guard exits 75
    when the guard is occupied (and runs its command otherwise), the diagnostics record whether they ran under it."""
    def run_step(self, guard_code, diagnostics_code=0):
        import re
        import subprocess
        text = (KIT / '.github/workflows/sandbox-kit-chain-cluster-apply.yml').read_text()
        block = re.search(r'name: Print masked cluster failure tail and retain full output\n(?:.*\n)*?        run: \|\n((?:          .*\n|\n)+)', text).group(1)
        script = '\n'.join(line[10:] for line in block.splitlines()).replace('${{ steps.prepare.outputs.attempt }}', '3')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'scripts/operations').mkdir(parents=True)
            (root / 'scripts/operations/with_guard.py').write_text(
                'import os, subprocess, sys\ncode = int(os.environ["FAKE_GUARD"])\nif code:\n    sys.exit(code)\n'
                'sys.exit(subprocess.run(sys.argv[sys.argv.index("--") + 1:], env=dict(os.environ, GUARDED="yes")).returncode)\n')
            (root / 'scripts/operations/cluster_phase_diagnostics.py').write_text(
                'import os, sys\nopen(os.environ["TRACE"], "a").write("guarded=%s\\n" % os.environ.get("GUARDED", "no"))\nsys.exit(int(os.environ["FAKE_DIAG"]))\n')
            env = dict(os.environ, FAKE_GUARD=str(guard_code), FAKE_DIAG=str(diagnostics_code), TRACE=str(root / 'trace'), ROLE='r', ACCOUNT='a', REGION='g', BUCKET='b',
                       ENVIRONMENT='sandboxkit', CHAIN_ID='chain-1', STAGE='platform', RUNNER_TEMP=str(root / 'tmp'))
            result = subprocess.run(['bash', '-c', script], cwd=root, env=env, capture_output=True, text=True)
            trace = (root / 'trace').read_text().split() if (root / 'trace').exists() else []
        return result.returncode, trace, result.stdout

    def test_with_the_guard_free_the_diagnostics_run_once_under_it(self):
        self.assertEqual(self.run_step(0)[:2], (0, ['guarded=yes']))

    def test_with_the_guard_occupied_the_logs_and_retention_still_run_without_it(self):
        code, trace, out = self.run_step(75)
        self.assertEqual((code, trace), (0, ['guarded=no']))
        self.assertIn('guard is occupied', out)

    def test_any_other_guard_failure_is_not_retried_and_still_fails_the_step(self):
        self.assertEqual(self.run_step(1)[:2], (1, []))

    def test_a_diagnostics_failure_is_passed_on_in_both_paths(self):
        self.assertEqual(self.run_step(0, 2)[:2], (2, ['guarded=yes']))
        self.assertEqual(self.run_step(75, 2)[:2], (2, ['guarded=no']))


class LiveReads(unittest.TestCase):
    FAILURE = 'RuntimeError: Main IAM token handoff failed (token HTTP 404 via envoy; realm HTTP 404 via nginx)'

    def setUp(self):
        self.addCleanup(credential_redaction.set_sensitive_debug, False)
        credential_redaction.set_sensitive_debug(False)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'stage.log').write_text('Guard acquired\nTraceback\n' + self.FAILURE + '\n')
        self.review = self.root / 'review.json'
        self.review.write_text(json.dumps({'stages': {'platform': {}}}))
        self.plan = self.root / 'plan.json'
        self.plan.write_text(json.dumps({'variables': {}, 'resource_changes': []}))

    def run_main(self, flag, guard):
        config = dict(ke.load())
        config.pop('allow_sensitive_debug_logs', None)
        if flag is not None:
            config['allow_sensitive_debug_logs'] = flag
        retained, out, calls = {}, io.StringIO(), []
        env = {k: v for k, v in os.environ.items() if k != 'KIT_OPERATION_GUARD'}
        if guard is not None:
            env['KIT_OPERATION_GUARD'] = guard
        live = lambda review, plan, log_root, stage: calls.append(stage) or {'workloads/incomplete-status.txt': b'No failed or incomplete Jobs\n',
                                                                           'routing/istio-routes.json': b'{}\n'}
        with mock.patch.object(ke, 'load', return_value=config), mock.patch('chain_authorization_dispatch.authorization_store', return_value=object()), \
                mock.patch.object(cpd, 'collect_stage_workload_diagnostics', side_effect=live), \
                mock.patch.object(cpd, 'retain_diagnostics', side_effect=lambda env_, chain, st, attempt, files, **kw: retained.update(files) or {}), \
                mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cpd.main(['--environment', 'sandboxkit', '--chain-id', 'chain-1', '--stage', 'platform', '--attempt', '1', '--review', str(self.review),
                      '--plan-json', str(self.plan), '--work', str(self.root)])
        return out.getvalue(), retained, calls

    def test_without_the_guard_the_local_logs_are_retained_and_shown_and_the_live_reads_are_reported_unavailable(self):
        for flag in (None, False, True):
            for guard in (None, 'environment/another'):
                with self.subTest(flag=flag, guard=guard):
                    output, retained, calls = self.run_main(flag, guard)
                    self.assertEqual(calls, [])                                       # no live read was attempted
                    self.assertIn(self.FAILURE, output)                               # the original failure is shown...
                    self.assertIn(self.FAILURE, retained['stage.log'].decode())       # ... and retained
                    self.assertIn('Live cluster reads were NOT made', retained['workloads/live-reads-unavailable.txt'].decode())
                    self.assertIn('Live cluster reads were NOT made', output)         # said in the display too, not only in the store
                    self.assertNotIn('routing/istio-routes.json', retained)

    def test_with_the_guard_held_for_this_environment_the_live_reads_are_made_and_nothing_is_reported_unavailable(self):
        for flag in (None, False, True):
            with self.subTest(flag=flag):
                output, retained, calls = self.run_main(flag, 'environment/sandboxkit')
                self.assertEqual(calls, ['platform'])
                self.assertIn('routing/istio-routes.json', retained)
                self.assertNotIn('workloads/live-reads-unavailable.txt', retained)
                self.assertIn(self.FAILURE, output)

    def test_main_never_takes_or_waits_for_the_guard(self):
        source = (KIT / 'scripts/operations/cluster_phase_diagnostics.py').read_text()
        for needle in ('with_guard', 'time.sleep', 'put-object', 'If-None-Match'):
            self.assertNotIn(needle, source)

    def test_every_failure_step_is_time_bounded_so_it_cannot_delay_the_teardown_jobs(self):
        import re
        for workflow, name in (('sandbox-kit-chain-cluster-apply.yml', 'Print masked cluster failure tail and retain full output'),
                               ('sandbox-kit-chain-capacity-apply.yml', 'Print masked failure tail and retain full output for the capacity'),
                               ('sandbox-kit-chain-cluster-verify.yml', 'Print masked verification failure tail and retain full output')):
            text = (KIT / '.github/workflows' / workflow).read_text()
            block = text[text.index('- name: ' + name):].split('\n      - name:')[0]
            self.assertRegex(block, r'timeout-minutes: 15', workflow)


if __name__ == '__main__':
    unittest.main()

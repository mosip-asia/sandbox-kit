"""The Elasticsearch/Kibana setup Job is outside every wait: its state is reported as a warning and never fails the platform stage.

REAL: the report and the run summary. SIMULATED: the cluster's Job listing."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import run_summary
from reference_first_run import FirstRun


def job(name, **status):
    return {'metadata': {'name': name, 'namespace': 'cattle-logging-system'}, 'status': status}


class Report(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.logs = Path(temp.name)
        (self.logs / 'step1/commands').mkdir(parents=True)

    def report(self, listing):
        def obj(cluster, args):
            self.assertEqual((cluster, args), ('main', ['get', 'jobs', '-n', 'cattle-logging-system']))
            if isinstance(listing, Exception):
                raise listing
            return {'items': listing}
        run = object.__new__(FirstRun)
        run.kube = types.SimpleNamespace(obj=obj)
        run.commands = types.SimpleNamespace(work=self.logs / 'step1/commands')
        return run.report_logging_initializer()

    def test_each_state_is_named(self):
        done = job('kit-logging-init-abc', succeeded=1)
        failed = job('kit-logging-init-abc', conditions=[{'type': 'Failed', 'status': 'True'}])
        cases = [([done], 'succeeded'), ([failed], 'failed'), ([job('kit-logging-init-abc', active=1)], 'unfinished'),
                 ([job('rancher-logging-other', succeeded=1)], 'absent'), (RuntimeError('API refused'), 'unreadable')]
        for listing, state in cases:
            with self.subTest(state=state):
                self.assertEqual(self.report(listing), state)

    def test_the_output_of_a_job_that_did_not_succeed_is_kept_masked(self):
        run = object.__new__(FirstRun)
        run.commands = types.SimpleNamespace(work=self.logs / 'step1/commands')
        run.kube = types.SimpleNamespace(obj=lambda *a: {'items': [job('kit-logging-init-abc', conditions=[{'type': 'Failed', 'status': 'True'}])]},
                                         call=lambda cluster, args: b'curl: (22) The requested URL returned error: 400 password=Zq9secretvalue')
        self.assertEqual(run.report_logging_initializer(), 'failed')
        kept = (self.logs / 'step1/commands/logging-initializer.log').read_text()
        self.assertIn('returned error: 400', kept)
        self.assertNotIn('Zq9secretvalue', kept)

    def test_a_report_that_cannot_be_written_does_not_fail_the_stage(self):
        run = object.__new__(FirstRun)
        run.kube = types.SimpleNamespace(obj=lambda *a: {'items': []})
        run.commands = types.SimpleNamespace(work=self.logs / 'missing/commands')
        self.assertEqual(run.report_logging_initializer(), 'absent')

    def test_the_run_summary_shows_it_and_warns_unless_it_succeeded(self):
        self.report([job('kit-logging-init-abc', active=1)])
        summary = run_summary.summarize(self.logs)
        self.assertEqual(summary['logging_initializer'], 'unfinished')
        self.assertIn('::warning title=Logging setup::', run_summary.warnings(summary)[0])
        self.report([job('kit-logging-init-abc', succeeded=1)])
        self.assertEqual(run_summary.warnings(run_summary.summarize(self.logs)), [])

    def test_it_is_reported_after_platform_and_mosip_verification_even_when_they_fail(self):
        for stage, method in (('platform', 'verify_platform'), ('mosip', 'verify_mosip')):
            run = object.__new__(FirstRun)
            run.stage, seen = stage, []
            run.identity = lambda: None
            run.report_logging_initializer = lambda: seen.append(stage)
            setattr(run, method, lambda: (_ for _ in ()).throw(ValueError('verification failed')))
            with self.subTest(stage), self.assertRaises(ValueError):
                run.verify()
            self.assertEqual(seen, [stage])

    def test_a_platform_run_without_any_state_warns_that_it_was_not_checked(self):
        script = [sys.executable, str(KIT / 'scripts/operations/run_summary.py')]
        run = lambda *args: subprocess.run(script + list(args), capture_output=True, text=True, check=True).stdout
        self.assertIn('NOT CHECKED', run('--logging-warning', str(self.logs)))
        self.assertIn('NOT CHECKED', run(str(self.logs), 'platform', 'deploy', 'sandboxkit'))
        for quiet in (('rancher', 'deploy', 'sandboxkit'), ('platform', 'plan', 'sandboxkit')):
            self.assertNotIn('::warning', run(str(self.logs), *quiet))
        self.assertIn('NOT CHECKED', run('--logging-warning', str(self.logs), 'sandboxkit'))
        selection = [name for name, row in json.loads((KIT / 'sandbox-kit.config.json').read_text())['environments'].items() if row['profile'] != 'rdi-reference']
        for name in selection[:1]:
            self.assertNotIn('::warning', run('--logging-warning', str(self.logs), name))

    def test_a_public_summary_copies_nothing_unknown(self):
        secret = 'huntertwo'
        (self.logs / 'stage.log').write_text(json.dumps({'action': 'verify', 'stages': ['mosip', secret], 'survivors': {secret: [secret]},
                                                         'journey_diagnosis': {secret: {'jobs': [{'name': secret}]}, 'databases': {'x': [secret]}},
                                                         'journey': {'client_id': secret, 'job_failure': {'job': secret}, 'databases': {secret: secret}},
                                                         'ida_salts': {'copied_from_idrepo': secret}}) + '\n')
        (self.logs / 'commands').mkdir()
        (self.logs / 'commands/review-result.json').write_text(json.dumps({secret: secret, 'note': 'use %s now' % secret}))
        with patch.dict('os.environ', {'GITHUB_ACTIONS': 'true', 'GITHUB_EVENT_PATH': '/nonexistent'}):
            out = json.dumps(run_summary.summarize(self.logs))
        self.assertNotIn(secret, out)
        self.assertIn('"verify"', out)
        self.assertIn('"mosip"', out)

    def test_a_stage_without_the_report_stays_silent(self):
        summary = run_summary.summarize(self.logs)
        self.assertNotIn('logging_initializer', summary)
        self.assertEqual(run_summary.warnings(summary), [])


if __name__ == '__main__':
    unittest.main()

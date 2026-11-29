"""Printed error text in a public repository, and diagnostic files masked before they are uploaded.

REAL: the shared text rules, the upload masking and the workflow step. SIMULATED: the log texts and the run's visibility."""
import json
import os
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
import credential_redaction
import public_facts
import redact_log

SECRET = 'Zq81hunter2secret'
PUBLIC = {'GITHUB_ACTIONS': 'true', 'GITHUB_EVENT_PATH': '/nonexistent'}


class PrintedText(unittest.TestCase):
    def test_a_public_log_gets_only_facts_and_other_runs_get_the_text(self):
        message = 'RuntimeError: login %s refused (token HTTP 401)' % SECRET
        self.assertEqual(public_facts.text(message, {}), message)
        shown = public_facts.text(message, PUBLIC)
        self.assertNotIn(SECRET, shown)
        self.assertIn('HTTP 401', shown)
        self.assertEqual(public_facts.text(SECRET, PUBLIC), '<withheld>')

    def test_a_printed_result_keeps_everything_but_its_copied_text(self):
        result = {'checks': {'iam': True}, 'sites_checked': ['admin'], 'diagnostics': [{'step': 'admin', 'candidates': [{'url': 'https://admin.example.org/', 'status': 404,
                                                                                                           'error': 'bad ' + SECRET}]}]}
        self.assertEqual(public_facts.scrub(result, {}), result)
        shown = public_facts.scrub(result, PUBLIC)
        self.assertNotIn(SECRET, json.dumps(shown))
        self.assertEqual(shown['checks'], result['checks'])
        self.assertEqual(shown['diagnostics'][0]['candidates'][0]['url'], 'https://admin.example.org/')
        self.assertEqual(shown['diagnostics'][0]['candidates'][0]['status'], 404)


class JourneyPageText(unittest.TestCase):
    def test_page_bodies_titles_and_header_values_are_withheld_in_public(self):
        row = {'step': 'admin', 'status': 200, 'body_prefix': SECRET, 'page_title': SECRET, 'headers': {'server': SECRET, 'location': 'https://a.example.org/?x=' + SECRET}}
        result = {'diagnostics': [row], 'login_response': {'status': 302, 'headers': {'via': SECRET}}}
        shown = public_facts.scrub(result, PUBLIC)
        self.assertNotIn(SECRET, json.dumps(shown))
        self.assertEqual(shown['diagnostics'][0]['status'], 200)
        self.assertEqual(public_facts.scrub(result, {}), result)


class Upload(unittest.TestCase):
    def test_output_files_are_masked_whole_and_handoffs_are_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'commands').mkdir()
            output = {'stage.log': 'Guard retained: reconcile running processes before releasing it\npassword=%s\n"review_sha256": "%s"\n' % (SECRET, 'a' * 64),
                      'commands/collect-1.stdout': 'token: %s\nError: real cause\n' % SECRET, 'commands/collect-1.stderr': 'Authorization: Bearer abcdefgh123\n'}
            handoffs = {'commands/main.kubeconfig': 'client-key-data: ' + SECRET, 'commands/postgres.password': SECRET, 'commands/prepared-plan.json': json.dumps({'password': SECRET})}
            for name, text in {**output, **handoffs}.items():
                (root / name).write_text(text)
            self.assertEqual(redact_log.protect_directory(root), (3, 0))
            for name, text in handoffs.items():
                self.assertEqual((root / name).read_text(), text)
            everything = ''.join((root / name).read_text() for name in output)
            self.assertNotIn(SECRET, everything)
            self.assertNotIn('abcdefgh123', everything)
            for kept in ('Guard retained: reconcile running processes before releasing it', '"review_sha256": "%s"' % ('a' * 64), 'Error: real cause'):
                self.assertIn(kept, everything)

    def test_raw_cluster_snapshots_are_masked_and_records_with_similar_names_are_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'snapshots'
            root.mkdir()
            snapshots = ('01-keymanager-events.txt', '02-keymanager-jobs.txt', '02-keymanager-error.txt', '03-keymanager-keygen.status.json')
            records = ('mosip-workload-status.json', 'rancher-cluster-status.json', 'notes.txt')
            for name in snapshots + records:
                (root / name).write_text('password=%s\n' % SECRET)
            self.assertEqual(redact_log.protect_directory(tmp), (len(snapshots), 0))
            for name in snapshots:
                self.assertNotIn(SECRET, (root / name).read_text(), name)
            for name in records:
                self.assertIn(SECRET, (root / name).read_text(), name)

    def test_a_chain_step_publishes_what_recipes_read_and_no_raw_output(self):
        import fnmatch
        import stage_chain
        calls = []
        chain = stage_chain.Chain.__new__(stage_chain.Chain)
        chain.a = types.SimpleNamespace(run_id='123', region='r', bucket='b', kms_key_arn='')
        chain.environment, chain.call = 'sandboxkit', lambda label, command: calls.append(command)
        chain.keep(1, Path('/work'))
        command = calls[0]
        patterns = [command[i + 1] for i, word in enumerate(command) if word == '--exclude']
        excluded = lambda name: any(fnmatch.fnmatch(name, pattern) for pattern in patterns)
        for name in ('collect-1.stdout', 'x.stderr', 'stage.log', '01-ns-events.txt', '01-ns-job.status.json', 'esignet-iam-a.token'):
            self.assertTrue(excluded(name), name)
        for name in ('review-result.json', 'hosts/main.kubeconfig', 'hosts/postgres.password', 'foundation-inventory.json', 'prepared-plan.json'):
            self.assertFalse(excluded(name), name)
        with patch.object(credential_redaction, 'sensitive_debug_enabled', return_value=True):
            self.assertEqual(stage_chain.raw_exclusions(), [])

    def test_a_file_that_cannot_be_masked_is_not_left_raw(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'x.log').write_text(SECRET)
            with patch.object(redact_log.diag_safety, 'protect', side_effect=MemoryError):
                self.assertEqual(redact_log.protect_directory(tmp), (0, 1))
            self.assertNotIn(SECRET, (Path(tmp) / 'x.log').read_text())

    def test_the_stage_workflow_masks_before_it_uploads_and_uploads_no_output_if_masking_cannot_run(self):
        text = (KIT / '.github/workflows/sandbox-kit-reference-stages.yml').read_text()
        step = text.split('Retain encrypted private diagnostics and ordinary run record', 1)[1].split('- name:', 1)[0]
        self.assertLess(step.index('redact_log.py --protect'), step.index('aws s3 sync'))
        self.assertIn("--exclude '*.stdout'", step)

class TestStepsInActions(unittest.TestCase):
    def test_workflow_test_steps_do_not_inherit_the_repository_visibility(self):
        for name, step in (('sandbox-kit-reference-stages.yml', 'Rehearse the actual stage dispatcher'), ('sandbox-kit-preparation.yml', 'Exercise protected inputs')):
            path = KIT / '.github/workflows' / name
            if name != 'sandbox-kit-reference-stages.yml' and not path.is_file():
                continue
            body = path.read_text().split(step, 1)[1].split('\n      - ', 1)[0]
            self.assertLess(body.index('unset GITHUB_ACTIONS'), body.index('unittest'), name)


if __name__ == '__main__':
    unittest.main()

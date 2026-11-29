"""Missing, truncated and unreadable evidence: the diagnostics must still show the original failure, never hide it, and never stop cleanup.

REAL: cluster_phase_diagnostics.main (collection, findings, printed tail, retention call), small_vpn_journey.journey_record, sites_summary.rows.
SIMULATED: the runner's work directory (files written by the test), the protected store. Run in both modes of allow_sensitive_debug_logs."""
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

FAILURE = 'RuntimeError: Main IAM token handoff failed (token HTTP 404 via envoy; realm HTTP 404 via nginx)'
STAGE_LOG = 'Guard acquired: environment/sandboxkit\nTraceback (most recent call last):\n' + FAILURE + '\nGuard released\n'


class Case(unittest.TestCase):
    def setUp(self):
        self.addCleanup(credential_redaction.set_sensitive_debug, False)
        credential_redaction.set_sensitive_debug(False)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        (self.work / 'commands').mkdir()

    def run_main(self, flag=None, stage='platform', retain=None):
        config = dict(ke.load())
        config.pop('allow_sensitive_debug_logs', None)
        if flag is not None:
            config['allow_sensitive_debug_logs'] = flag
        retained, out = {}, io.StringIO()

        def keep(env, chain, st, attempt, files, **kw):
            if retain is not None:
                raise retain
            retained.update(files)
            return {}
        try:
            with mock.patch.object(ke, 'load', return_value=config), mock.patch('chain_authorization_dispatch.authorization_store', return_value=object()), \
                    mock.patch.object(cpd, 'retain_diagnostics', side_effect=keep), mock.patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(self.work / 'summary.md')}), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                cpd.main(['--environment', 'sandboxkit', '--chain-id', 'chain-1', '--stage', stage, '--attempt', '1', '--work', str(self.work)])
            code = 0
        except SystemExit as stop:
            code = stop.code
        return out.getvalue(), retained, code

    def both_modes(self, check):
        for flag in (None, False, True):
            with self.subTest(flag=flag):
                check(*self.run_main(flag))


class UnreadableReceipts(Case):
    def test_a_truncated_command_receipt_does_not_hide_the_stage_log(self):
        (self.work / 'stage.log').write_text(STAGE_LOG)
        (self.work / 'commands/platform-apply.json').write_text('{"status": "fail')          # the runner died while writing it
        def check(output, retained, code):
            self.assertEqual(code, 0)
            self.assertIn(FAILURE, output)
            self.assertEqual(retained['stage.log'].decode(), STAGE_LOG)
        self.both_modes(check)

    def test_a_receipt_that_is_not_an_object_or_has_no_status_is_skipped_not_fatal(self):
        (self.work / 'stage.log').write_text(STAGE_LOG)
        (self.work / 'commands/platform-a.json').write_text('[1, 2, 3]')
        (self.work / 'commands/platform-b.json').write_text('{"phase": "x"}')
        (self.work / 'commands/platform-c.json').write_bytes(b'\xff\xfe\x00 not json')
        def check(output, retained, code):
            self.assertEqual(code, 0)
            self.assertIn(FAILURE, output)
        self.both_modes(check)

    def test_the_readable_failed_receipt_is_still_used_next_to_a_broken_one(self):
        (self.work / 'commands/platform-bad.json').write_text('{')
        (self.work / 'commands/platform-good.json').write_text(json.dumps({'status': 'failed'}))
        (self.work / 'commands/platform-good.stderr').write_text('terraform: Error: inconsistent result')
        output, retained, code = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn('terraform: Error: inconsistent result', output)
        self.assertIn('phase.json', retained)

    def test_the_collection_says_which_receipts_it_could_not_read_without_their_content(self):
        (self.work / 'stage.log').write_text(STAGE_LOG)
        (self.work / 'commands/platform-apply.json').write_text('{"status": "fail')
        output, retained, _ = self.run_main()
        note = retained['collection-notes.txt'].decode()
        self.assertIn('platform-apply.json', note)
        self.assertNotIn('"status"', note)


class MissingAndPartial(Case):
    def test_only_a_network_log_and_an_init_log_which_is_all_the_verify_job_writes_still_shows_them(self):
        (self.work / 'network.log').write_text('[#] ip link add kit-reference type wireguard')
        (self.work / 'init.log').write_text('Terraform has been successfully initialized!')
        def check(output, retained, code):
            self.assertEqual(code, 0)
            self.assertIn('Terraform has been successfully initialized!', output)
        self.both_modes(check)

    def test_nothing_to_collect_fails_the_step_with_a_message_and_prints_no_invented_evidence(self):
        output, retained, code = self.run_main()
        self.assertNotEqual(code, 0)
        self.assertEqual(retained, {})

    def test_a_stage_log_cut_in_the_middle_of_a_multibyte_character_is_shown_with_a_replacement_not_an_error(self):
        (self.work / 'stage.log').write_bytes(STAGE_LOG.encode() + 'café'.encode()[:-1])
        def check(output, retained, code):
            self.assertEqual(code, 0)
            self.assertIn(FAILURE, output)
        self.both_modes(check)

    def test_a_very_large_log_is_bounded_and_keeps_the_end_where_the_failure_is(self):
        (self.work / 'stage.log').write_text('noise line\n' * 200000 + STAGE_LOG)
        output, retained, code = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn(FAILURE, output)
        self.assertLess(len(output.encode()), 80000)
        self.assertEqual(len(retained['stage.log']), len(('noise line\n' * 200000 + STAGE_LOG).encode()))     # the retained copy is whole

    def test_a_failure_in_the_structured_findings_is_recorded_and_the_tail_and_retention_still_happen(self):
        (self.work / 'stage.log').write_text(STAGE_LOG)
        with mock.patch.object(cpd, 'structured_findings', side_effect=ValueError('findings bug')):
            output, retained, code = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn(FAILURE, output)
        self.assertIn('findings_failed', retained['findings.json'].decode())


class RetentionFails(Case):
    def test_when_the_store_is_unavailable_the_original_failure_has_already_been_shown_and_the_step_fails(self):
        (self.work / 'stage.log').write_text(STAGE_LOG)
        for flag in (None, False, True):
            with self.subTest(flag=flag):
                output, retained, code = self.run_main(flag, retain=OSError('store unreachable with token=abc1234567890'))
                self.assertIn(FAILURE, output)                                   # printed before the retention was attempted
                self.assertNotEqual(code, 0)
                self.assertEqual(retained, {})


class JourneyEvidence(unittest.TestCase):
    def test_a_journey_with_incomplete_evidence_still_produces_a_record_and_a_summary(self):
        import small_vpn_journey as journey
        import sites_summary
        record = journey.journey_record('sandboxkit', 'chain-1', 'example.org', {}, [{'step': 'Admin page'}, {'step': 'Keycloak admin sign-in', 'candidates': [{}]}, {}], [])
        self.assertEqual(record['assertions'], {'admin_page_loaded': False, 'prereg_page_loaded': False, 'keycloak_sign_in_form_presented': False, 'keycloak_admin_signed_in': False, 'keycloak_admin_api_read': False})
        self.assertEqual(len(record['sites']), 3)
        self.assertIs(record['runtime_accepted'], False)
        sites_summary.rows({'checks': {}, 'diagnostics': []}, 'example.org')

if __name__ == '__main__':
    unittest.main()

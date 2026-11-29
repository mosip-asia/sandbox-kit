"""redact_log.py (public-repo plan S27): workflow log tails are masked unless the private-only unmasked mode is on."""
import contextlib
import io
from pathlib import Path
import re
import sys
import tempfile
import traceback
import types
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import credential_redaction
import redact_log

PEM = '-----BEGIN PRIVATE KEY-----\n' + ('QUJD' * 20 + '\n') * 30 + '-----END PRIVATE KEY-----\n'
LOG = PEM + 'password=hunter2hunter2xyz\nterraform apply failed: token HTTP 404\n'


class RedactLog(unittest.TestCase):
    def test_malformed_json_refuses_masking(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'reference-logs' / 'commands'
            root.mkdir(parents=True)
            (root / 'prepared-plan.json').write_text('{"password": "huntertwo"')
            with self.assertRaises(RuntimeError):
                redact_log.known_values(tmp, {})

    def test_unreadable_structured_input_refuses_masking(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'reference'
            root.mkdir()
            (root / 'input.json').write_bytes(b'\xff')
            with self.assertRaises(RuntimeError):
                redact_log.known_values(tmp, {})

    def test_yaml_inputs_supply_sensitive_values_for_retained_diagnostics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'reference'
            root.mkdir()
            (root / 'input.yaml').write_text('password: huntertwo\n')
            fake_yaml = types.SimpleNamespace(safe_load_all=lambda text: [{'password': 'huntertwo'}])
            with mock.patch.dict('sys.modules', {'yaml': fake_yaml}):
                values = redact_log.known_values(tmp, {})
            self.assertIn('huntertwo', values)
            log = root / 'example.stdout'
            log.write_text('Error: connection refused for huntertwo')
            redact_log.protect_directory(tmp, values)
            self.assertNotIn('huntertwo', log.read_text())

    def test_step_inputs_supply_sensitive_values_for_retained_diagnostics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'reference-logs' / 'step01' / 'commands'
            root.mkdir(parents=True)
            (root / 'prepared-plan.json').write_text('{"password": "huntertwo"}')
            log = root / 'example.stdout'
            log.write_text('Error: connection refused for huntertwo')
            values = redact_log.known_values(tmp, {})
            redact_log.protect_directory(tmp, values)
            self.assertNotIn('huntertwo', log.read_text())
            with mock.patch.object(redact_log, 'MAX_INPUT_BYTES', 8):
                with self.assertRaises(RuntimeError):
                    redact_log.known_values(tmp, {})

    def test_oversized_json_refuses_diagnostic_masking(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'reference-logs' / 'commands'
            root.mkdir(parents=True)
            (root / 'prepared-plan.json').write_text('{"password": "huntertwo"}')
            with mock.patch.object(redact_log, 'MAX_INPUT_BYTES', 8):
                with self.assertRaises(RuntimeError):
                    redact_log.known_values(tmp, {})

    def run_main(self, debug, lines):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'stage.log'
            path.write_text(LOG)
            out = io.StringIO()
            self.addCleanup(credential_redaction.set_sensitive_debug, False)
            def configure():
                credential_redaction.set_sensitive_debug(debug)
                return debug
            with mock.patch.object(credential_redaction, 'configure_or_protected', side_effect=configure), contextlib.redirect_stdout(out):
                self.assertEqual(redact_log.main(['--lines', str(lines), str(path)]), 0)
            return out.getvalue()

    def test_masked_by_default_even_when_the_tail_would_cut_a_key_block(self):
        out = self.run_main(False, 12)
        self.assertNotIn('QUJDQUJD', out)
        self.assertNotIn('hunter2hunter2xyz', out)
        self.assertIn('token HTTP 404', out)

    def test_a_value_the_run_holds_is_masked_however_it_is_spelled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'reference').mkdir()
            (root / 'reference/main.tfvars.json').write_text('{"external_credentials": {"postgres_root_password": "huntertwo", "database_user": "postgres"}}')
            (root / 'reference-credentials').write_text('[kit]\naws_secret_access_key=plainwordsecret\n')
            values = redact_log.known_values(tmp, {'KEYCLOAK_ADMIN_PASSWORD': 'otherword'})
            self.assertEqual(set(values), {'huntertwo', 'plainwordsecret', 'otherword'})
            (root / 'stage.log').write_text('Error: login huntertwo failed for postgres\nthe password is huntertwo\nplainwordsecret refused otherword\n')
            out = io.StringIO()
            with mock.patch.dict('os.environ', {'RUNNER_TEMP': tmp, 'KEYCLOAK_ADMIN_PASSWORD': 'otherword'}), contextlib.redirect_stdout(out), \
                    mock.patch.object(credential_redaction, 'configure_or_protected', return_value=False):
                self.assertEqual(redact_log.main(['--lines', '10', str(root / 'stage.log')]), 0)
        for secret in values:
            self.assertNotIn(secret, out.getvalue())
        self.assertIn('failed for postgres', out.getvalue())

    def test_output_that_is_not_recognised_as_an_error_is_counted_and_withheld(self):
        text = 'admin credentials follow\nhuntertwo\nuse Zq9mixedValue77 now\nError: request Zq9mixedValue77 refused\n  \u2502 detail line\n'
        out = redact_log.tail(text, 10)
        self.assertEqual(out[1:], ['Error: request <token> refused', '  \u2502 detail line'])
        self.assertIn('3 line(s) not shown', out[0])

    def test_the_cause_lines_of_a_plain_terraform_error_and_the_result_line_are_printed(self):
        text = 'Error: installation failed\n\ncannot re-use a name that is still in use\ncontext deadline exceeded\nno matches for kind "Gateway"\n{"action": "inspect", "presence": "present"}'
        out = '\n'.join(redact_log.tail(text, 10))
        for line in text.splitlines():
            if line:
                self.assertIn(line, out)

    def test_a_public_run_copies_nothing_from_the_log(self):
        secret = 'huntertwo'
        text = '\n'.join(['Error: installation failed for %s' % secret, '  cannot re-use a name that is still in use', secret, 'RuntimeError: bad login %s (token HTTP 404)' % secret,
                          '  File "/home/runner/work/%s/scripts/operations/reference_first_run.py", line 12, in verify' % secret,
                          '%sError: refused' % secret.title(), 'module.external.kubernetes_secret_v1.postgres: Creation errored KER-KMA-004'])
        with mock.patch.dict('os.environ', {'GITHUB_ACTIONS': 'true', 'GITHUB_EVENT_PATH': '/nonexistent'}):
            out = '\n'.join(redact_log.tail(text, 20))
        self.assertNotIn(secret, out.lower())
        for fact in ('installation failed', 'cannot re-use a name', 'RuntimeError', 'HTTP 404', 'reference_first_run.py line 12', 'KER-KMA-004',
                     'resource module.external.kubernetes_secret_v1.postgres', 'creation errored'):
            self.assertIn(fact, out)

    def test_the_private_unmasked_mode_prints_the_tail_unchanged(self):
        self.assertEqual(self.run_main(True, 2).splitlines(), LOG.splitlines()[-2:])

    def test_no_shipped_workflow_prints_a_raw_tail_of_a_run_log(self):
        raw = [(p.name, number) for p in sorted((KIT / '.github/workflows').glob('sandbox-kit-*.yml'))
               for number, line in enumerate(p.read_text().splitlines(), 1) if re.search(r'\btail -(n )?[0-9]+ "?\$', line)]
        self.assertEqual(raw, [])

    def test_an_input_that_cannot_be_inspected_stops_the_masking_without_quoting_it(self):
        secret = 'huntertwo-in-the-parser-message'

        def broken(text):
            raise ValueError('could not parse near: ' + secret)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'reference').mkdir()
            (root / 'reference/main.kubeconfig').write_text('token: ' + secret)
            (root / 'x.log').write_text('Error: refused\n')
            for arguments in (['--protect', tmp], ['--lines', '5', str(root / 'x.log')]):
                err, out = io.StringIO(), io.StringIO()
                with self.subTest(arguments=arguments[0]), mock.patch.dict('os.environ', {'RUNNER_TEMP': tmp}), mock.patch.dict('os.environ', {'GITHUB_ACTIONS': ''}), \
                        mock.patch.dict('sys.modules', {'yaml': types.SimpleNamespace(safe_load_all=broken)}), contextlib.redirect_stderr(err), contextlib.redirect_stdout(out), \
                        mock.patch.object(credential_redaction, 'configure_or_protected', return_value=False):
                    self.assertEqual(redact_log.main(arguments), 1)
                self.assertNotIn(secret, out.getvalue() + err.getvalue())
            with mock.patch.dict('sys.modules', {'yaml': types.SimpleNamespace(safe_load_all=broken)}):
                try:
                    redact_log.known_values(tmp, {})
                except RuntimeError as error:
                    self.assertNotIn(secret, ''.join(traceback.format_exception(error)))
                else:
                    self.fail('an uninspectable input was accepted')
            out = io.StringIO()
            with mock.patch.dict('os.environ', {'RUNNER_TEMP': tmp, 'GITHUB_ACTIONS': 'true', 'GITHUB_EVENT_PATH': '/nonexistent'}), contextlib.redirect_stdout(out), \
                    mock.patch.object(credential_redaction, 'configure_or_protected', return_value=False):
                self.assertEqual(redact_log.main(['--lines', '5', str(root / 'x.log')]), 0)
            self.assertIn('none is copied into a public log', out.getvalue())

    def test_an_empty_json_input_does_not_stop_the_masking(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'reference').mkdir()
            (Path(tmp) / 'reference/empty.json').write_text('')
            self.assertEqual(redact_log.known_values(tmp, {}), ())


if __name__ == '__main__':
    unittest.main()

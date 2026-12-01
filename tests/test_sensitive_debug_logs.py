"""`allow_sensitive_debug_logs`: the lab switch that turns the application's masking of diagnostic output off, tested from stage.log to the printed output.

true: every application-level mask and redaction of diagnostic output is bypassed. false or omitted: the previous protected behaviour exactly (no length floor, no
other change; the tests compare the printed output with an independent computation by the same primitives).

REAL: kit_environments.allow_sensitive_debug_logs and check, credential_redaction.configure, diag_safety, cluster_phase_diagnostics.main (collection of stage.log and
the other logs, the structured findings, the printed tail, the retained files), debug_logging_notice.main, and the committed lab configuration.
SIMULATED: the configuration returned to main (each value variant), the protected store (the retained files are captured), and the failure log's text.
NOT covered: GitHub Actions' own secret masking, which application code cannot disable and which may still replace registered secret values in a displayed log."""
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
import debug_logging_notice
import diag_safety as ds
import kit_environments as ke

LIVE = 'k9X-Live-Admin-Credential-0123456789abcdef'
PASSWORD_LINE = 'initializer rejected password=hunter2hunter2xyz'
STAGE_LOG = '''Guard acquired: environment/sandboxkit
Traceback (most recent call last):
  File "scripts/operations/reference_first_run.py", line 277, in verify
RuntimeError: Main IAM token handoff failed (token HTTP 404 via envoy; realm HTTP 404 via nginx)
Container exit_code=0 reason=Completed started Mon, 23 Nov 2026 08:00:32 +0000 on 10.100.0.1/32
%s
Guard released: environment/sandboxkit
''' % PASSWORD_LINE
# The values that garbled run 45112880177: single characters, digits and short words collected under secret-named containers, plus one real credential.
NOISY = ['a', 'f', 'p', 'P', 's', 'u', '1', '2', '4', '6', 'exit_code', 'Completed', 'sandbox', '404', LIVE]
READABLE = ('Main IAM token handoff failed (token HTTP 404 via envoy; realm HTTP 404 via nginx)', 'Guard acquired: environment/sandboxkit',
            'Container exit_code=0 reason=Completed', '08:00:32 +0000 on 10.100.0.1/32', 'Traceback (most recent call last):')


def configuration(**extra):
    config = dict(ke.load())
    config.pop('allow_sensitive_debug_logs', None)
    config.update(extra)
    return config


def run_locally(case):
    """Pin the repository-visibility guard to 'local' so these tests give the same answer on a workstation and in any CI (public or private)."""
    patcher = mock.patch.dict(os.environ, {'GITHUB_ACTIONS': ''})
    patcher.start()
    case.addCleanup(patcher.stop)


class Path_(unittest.TestCase):
    def setUp(self):
        run_locally(self)
        self.addCleanup(credential_redaction.set_sensitive_debug, False)
        credential_redaction.set_sensitive_debug(False)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'logs').mkdir()
        (self.root / 'logs/stage.log').write_text(STAGE_LOG)
        self.plan = self.root / 'plan.json'
        self.plan.write_text(json.dumps({'variables': {'noisy': {'sensitive': True, 'value': value} for value in NOISY[:-1]} | {'admin': {'sensitive': True, 'value': LIVE}},
                                         'resource_changes': []}))
        self.summary = self.root / 'summary.md'

    def run_main(self, config):
        """The failure step end to end: configuration -> collection of stage.log -> findings -> printed tail -> retained files. Returns (output, retained, exit)."""
        retained = {}
        out = io.StringIO()
        with mock.patch.object(ke, 'load', return_value=config), mock.patch('chain_authorization_dispatch.authorization_store', return_value=object()), \
                mock.patch.object(cpd, 'retain_diagnostics', side_effect=lambda env, chain, stage, attempt, files, **kw: retained.update(files) or {'files': sorted(files)}), \
                mock.patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(self.summary)}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            try:
                cpd.main(['--environment', 'sandboxkit', '--chain-id', 'chain-1', '--stage', 'platform', '--attempt', '1', '--work', str(self.root / 'logs'),
                          '--plan-json', str(self.plan)])
                code = 0
            except SystemExit as stop:
                code = stop.code
        return out.getvalue(), retained, code


class WhenTrue(Path_):
    def test_the_whole_path_leaves_ordinary_text_digits_and_the_404_readable_and_says_masking_is_off(self):
        output, retained, code = self.run_main(configuration(allow_sensitive_debug_logs=True))
        self.assertEqual(code, 0)
        for text in READABLE:
            self.assertIn(text, output)
        self.assertNotIn('<redacted>', output)
        self.assertNotIn('<live value>', output)
        self.assertIn('NOT MASKED: allow_sensitive_debug_logs is true', output)
        self.assertIn(credential_redaction.NOTICE, output)
        self.assertIn('SENSITIVE DEBUG LOGGING IS ENABLED', self.summary.read_text())
        findings = retained['findings.json'].decode()
        self.assertIn('token HTTP 404 via envoy; realm HTTP 404 via nginx', findings)
        self.assertNotIn('<live value>', findings)
        self.assertEqual(retained['stage.log'].decode(), STAGE_LOG)                 # the retained log is the log

    def test_no_application_mask_or_floor_is_left_active(self):
        self.run_main(configuration(allow_sensitive_debug_logs=True))
        self.assertTrue(credential_redaction.sensitive_debug_enabled())
        self.assertEqual(credential_redaction.mask('x a password=abc12345 AKIAABCDEFGHIJKLMNOP y', ['a', LIVE]), 'x a password=abc12345 AKIAABCDEFGHIJKLMNOP y')
        self.assertEqual(ds.redact('pw=%s token: abc.def.ghi' % LIVE, [LIVE]), 'pw=%s token: abc.def.ghi' % LIVE)
        self.assertEqual(ds.redact_structure({'password': 'abc', 'n': ['a']}, [LIVE]), {'password': 'abc', 'n': ['a']})
        self.assertEqual(ds.sanitize_url('https://u:p@h.example/x?token=abc'), 'https://u:p@h.example/x?token=abc')


class WhenFalseOrOmitted(Path_):
    def expected_tail(self, sensitive):
        """The previous protected behaviour, computed independently: mask the raw log with the sensitive values, then redact the section."""
        text = credential_redaction.mask(STAGE_LOG, sensitive)
        section = '\n'.join(['== stage.log =='] + text.splitlines())
        return ds.redact(section, sensitive)

    def check_protected(self, config):
        output, retained, code = self.run_main(config)
        self.assertEqual(code, 0)
        self.assertIn('live credentials masked', output)
        self.assertNotIn('SENSITIVE DEBUG LOGGING IS ENABLED', output)
        self.assertFalse(self.summary.exists() and 'SENSITIVE DEBUG' in self.summary.read_text())
        self.assertNotIn('hunter2hunter2xyz', output)                                 # the shape rules still mask a password
        self.assertNotIn(LIVE, output)
        self.assertNotIn(LIVE, retained['findings.json'].decode())
        self.assertFalse(credential_redaction.sensitive_debug_enabled())
        return output

    def test_false_is_the_previous_behaviour_exactly_even_with_short_values_in_the_sensitive_set(self):
        output = self.check_protected(configuration(allow_sensitive_debug_logs=False))
        self.assertIn(self.expected_tail(cpd.credential_values(None, 'platform', self.plan)), output)
        self.assertIn('<redacted>', output)                       # short values ARE still used as masks in protected mode (no floor was added)

    def test_omitted_defaults_to_false_and_behaves_the_same(self):
        self.assertNotIn('allow_sensitive_debug_logs', configuration())
        self.assertIs(ke.allow_sensitive_debug_logs(configuration()), False)
        omitted = self.check_protected(configuration())
        self.assertIn(self.expected_tail(cpd.credential_values(None, 'platform', self.plan)), omitted)

    def test_with_a_realistic_sensitive_set_the_404_and_ordinary_text_are_readable_in_protected_mode(self):
        self.plan.write_text(json.dumps({'variables': {'admin': {'sensitive': True, 'value': LIVE}}, 'resource_changes': []}))
        output = self.check_protected(configuration())
        for text in READABLE:
            self.assertIn(text, output)

    def test_a_real_credential_in_the_log_is_masked_when_protected(self):
        (self.root / 'logs/stage.log').write_text(STAGE_LOG + 'admin password is %s\n' % LIVE)
        output, _, _ = self.run_main(configuration())
        self.assertNotIn(LIVE, output)

    def test_the_masking_helpers_are_unchanged_when_the_switch_is_off(self):
        self.assertFalse(credential_redaction.sensitive_debug_enabled())
        self.assertEqual(credential_redaction.mask('x raw-secret y', ['raw-secret']), 'x <redacted> y')
        self.assertEqual(credential_redaction.mask('banana', ['a']), 'b<redacted>n<redacted>n<redacted>')           # a one-character value is still a mask
        self.assertEqual(ds.redact('user=ab host=ab pw=%s' % LIVE, [LIVE, 'ab']), 'user=ab host=ab pw=<live value>')      # under 6 characters: not a mask
        self.assertEqual(ds.redact('x abcdefgh y', ['abcdefgh']), 'x <live value> y')                                 # 8 characters: masked, as before (no 12-character floor)
        self.assertEqual(ds.redact('x abcdef y', ['abcdef']), 'x <live value> y')                                     # exactly 6: masked
        for bad in ('true', 1, None):
            with self.assertRaises(ValueError):
                credential_redaction.set_sensitive_debug(bad)


class WireGuardConfiguration(Path_):
    """KIT_WIREGUARD_CONFIG set in the failure step (the live workflow sets it for the VPN steps): the collected values were a tuple and `.add` raised."""
    CONFIG = '[Interface]\nPrivateKey = %s\nAddress = 10.200.0.2/32\n[Peer]\nEndpoint = vpn.example.org:51820\n' % ('wGk' + 'A' * 40 + '=')

    def run_with_wireguard(self, config):
        log = STAGE_LOG + 'wg setconf kit-reference <<\n' + self.CONFIG
        (self.root / 'logs/stage.log').write_text(log)
        with mock.patch.dict(os.environ, {'KIT_WIREGUARD_CONFIG': self.CONFIG}):
            return self.run_main(config)

    def test_protected_mode_with_a_non_empty_wireguard_configuration_does_not_crash_and_masks_it(self):
        output, retained, code = self.run_with_wireguard(configuration())
        self.assertEqual(code, 0)
        self.assertIn('Main IAM token handoff failed', output)
        self.assertNotIn('wGk' + 'A' * 40, output)
        self.assertNotIn('wGk' + 'A' * 40, retained['findings.json'].decode())

    def test_the_collected_values_stay_ordered_longest_first_with_the_wireguard_configuration_among_them(self):
        seen = []
        original = cpd.bounded_tail
        with mock.patch.object(cpd, 'bounded_tail', side_effect=lambda files, sensitive, *a, **k: seen.append(sensitive) or original(files, sensitive, *a, **k)):
            self.run_with_wireguard(configuration())
        values = seen[0]
        self.assertIsInstance(values, tuple)
        self.assertEqual([len(v) for v in values], sorted((len(v) for v in values), reverse=True))
        self.assertIn(self.CONFIG, values)
        self.assertIn(LIVE, values)

    def test_debug_mode_with_a_wireguard_configuration_does_not_crash_and_bypasses_masking(self):
        output, _, code = self.run_with_wireguard(configuration(allow_sensitive_debug_logs=True))
        self.assertEqual(code, 0)
        self.assertIn('wGk' + 'A' * 40, output)


class EntryPoints(Path_):
    """Which diagnostic entry points honour the switch. A process honours it only if it calls `credential_redaction.configure` (or `configure_or_protected`) itself; the
    shared maskers read the process-wide state, so any code run inside such a process (reference_runtime, profile_snapshot, the stage libraries) honours it too."""
    HONOURS = {  # script -> where it runs (deployment diagnostics of both profiles)
        'cluster_phase_diagnostics.py': 'failure step of cluster and hosts plan/review/apply (both profiles)',
        'reference_stages.py': 'every reference and selection stage command: capacity, hosts, Observation, Rancher, platform, MOSIP, verify, teardown',
        'chain_evidence.py': 'the orchestrator evidence job',
        'postgres_readiness.py': 'the platform preflight in the cluster apply',
        'masterdata_contract_runner.py': 'the MOSIP review step and the masterdata contract workflow',
        'net_diagnostic.py': 'the network diagnostic workflow',
        'job_rerun.py': 'the DEV repair workflow (recreates the failed keygen Job)',
        'small_vpn_journey.py': 'the small VPN journey',
        'redact_log.py': 'the failure log tails of the cluster, hosts, capacity and shared-base workflows',
        'tls_issue_runner.py': 'the certbot failure tail',
        'app_register_id.py': 'the register-id application workflow',
        'stage_chain.py': 'the chain action of the reference stage workflow: what each step publishes',
    }
    # Own, independent text shortening that is not a shared masker; not deployment failure diagnostics. Reported, deliberately not wired.
    OWN_MASKING = ('run_summary.py', 'esignet_journey.py', 'plan_export.py', 'action_run_record.py') if (KIT / 'scripts/operations/plan_export.py').is_file() else ('run_summary.py', 'esignet_journey.py', 'action_run_record.py')

    PRIVATE_ONLY = {'net_diagnostic.py', 'job_rerun.py', 'app_register_id.py'}      # in scripts/diagnostics/, which a public export does not carry

    def test_every_listed_entry_point_configures_the_switch_in_its_own_process(self):
        diagnostics = KIT / 'scripts/diagnostics'
        for name in self.HONOURS:
            path = next((folder / name for folder in (KIT / 'scripts/operations', diagnostics) if (folder / name).is_file()), None)
            if path is None and name in self.PRIVATE_ONLY:      # a public export does not carry them
                continue
            source = path.read_text()
            self.assertRegex(source, r'credential_redaction\.configure(_or_protected)?\(\)', name)

    def test_no_other_script_that_imports_the_shared_maskers_is_left_unconfigured(self):
        importers = {p.name for folder in ('scripts/operations', 'scripts/diagnostics') for p in (KIT / folder).glob('*.py')
                     if ('import diag_safety' in p.read_text() or 'from credential_redaction import' in p.read_text() or 'import credential_redaction' in p.read_text())}
        libraries = {'credential_redaction.py', 'diag_safety.py', 'reference_runtime.py', 'profile_snapshot.py', 'debug_logging_notice.py',
                     'reference_first_run.py'}   # honour it through the process: reference_stages.py configures the switch and runs the first initialization
        self.assertEqual(importers - libraries - set(self.HONOURS), set())

    def test_the_scripts_with_their_own_masking_do_not_use_the_shared_maskers_and_are_unchanged(self):
        for name in self.OWN_MASKING:
            source = (KIT / 'scripts/operations' / name).read_text()
            self.assertNotIn('credential_redaction', source, name)
            self.assertNotIn('diag_safety', source, name)

    def test_the_helper_turns_masking_off_prints_the_notice_on_stderr_and_an_invalid_value_keeps_it_on(self):
        for value, enabled, text in ((True, True, 'SENSITIVE DEBUG LOGGING IS ENABLED'), (False, False, ''), (None, False, 'masking stays ON'), ('true', False, 'masking stays ON')):  # None is a JSON null, not an omitted key
            with self.subTest(value=value):
                config = configuration(allow_sensitive_debug_logs=value)
                err, out = io.StringIO(), io.StringIO()
                with mock.patch.object(ke, 'load', return_value=config), contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
                    self.assertIs(credential_redaction.configure_or_protected(), enabled)
                self.assertIs(credential_redaction.sensitive_debug_enabled(), enabled)
                self.assertEqual(out.getvalue(), '')                     # stdout (a JSON result for some of these scripts) is never touched
                self.assertTrue(text in err.getvalue() if text else err.getvalue() == '')
        with mock.patch.object(ke, 'load', return_value=configuration()), contextlib.redirect_stderr(io.StringIO()):
            self.assertIs(credential_redaction.configure_or_protected(), False)                                  # omitted


class InvalidValues(Path_):
    def test_a_value_that_is_not_a_json_boolean_keeps_masking_on_in_the_diagnostics_and_is_refused_everywhere_else(self):
        for bad in ('true', 'false', 'yes', 1, 0, None, [], {}):
            with self.subTest(value=bad):
                output, retained, code = self.run_main(configuration(allow_sensitive_debug_logs=bad))
                self.assertEqual(code, 0)                                        # the diagnostic is still collected...
                self.assertIn('diagnostic masking stays ON', output)
                self.assertNotIn('hunter2hunter2xyz', output)                    # ...and protected
                self.assertNotIn('SENSITIVE DEBUG LOGGING IS ENABLED', output)
                self.assertFalse(credential_redaction.sensitive_debug_enabled())
                with self.assertRaises(ValueError):
                    ke.allow_sensitive_debug_logs(configuration(allow_sensitive_debug_logs=bad))
                with self.assertRaises(ValueError):
                    credential_redaction.configure(configuration(allow_sensitive_debug_logs=bad))
                self.assertIn('allow_sensitive_debug_logs must be true or false', ke.check(configuration(allow_sensitive_debug_logs=bad)))


class Configuration(unittest.TestCase):
    def setUp(self):
        run_locally(self)

    def test_the_checked_in_configuration_keeps_masking_on_and_the_whole_configuration_still_checks(self):
        config = ke.load()
        self.assertIs(config['allow_sensitive_debug_logs'], False)      # the unmasked diagnostic mode is opted into, never the default
        self.assertIs(ke.allow_sensitive_debug_logs(config), False)
        self.assertEqual(ke.check(config), [])
        self.assertEqual(ke.check(configuration(allow_sensitive_debug_logs=False)), [])
        self.assertEqual(ke.check(configuration()), [])

    def test_the_run_summary_notice_is_written_only_when_enabled_and_an_invalid_value_fails_the_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / 'summary.md'
            for value, expected_code, expected_text in ((True, 0, 'SENSITIVE DEBUG LOGGING IS ENABLED'), (False, 0, ''), (None, 0, ''), ('true', 1, '')):
                summary.write_text('')
                config = configuration() if value is None else configuration(allow_sensitive_debug_logs=value)
                with mock.patch.object(ke, 'load', return_value=config), mock.patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(summary)}), \
                        contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(debug_logging_notice.main(), expected_code)
                self.assertEqual(expected_text in summary.read_text() if expected_text else summary.read_text(), True if expected_text else '')

    def test_the_orchestrator_start_runs_the_notice_step(self):
        text = (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text()
        self.assertIn('python3 scripts/operations/debug_logging_notice.py', text)

    def test_the_diagnostics_step_and_the_stage_runner_configure_the_switch_from_the_configuration(self):
        for name in ('cluster_phase_diagnostics.py', 'reference_stages.py'):
            self.assertIn('credential_redaction.configure()', (KIT / 'scripts/operations' / name).read_text(), name)


class RepositoryVisibility(unittest.TestCase):
    """True is honoured only locally or in a private repository; a public, internal or unidentifiable repository refuses it (fail closed)."""

    def actions(self, payload):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        event = Path(tmp.name) / 'event.json'
        if payload is not None:
            event.write_text(payload if isinstance(payload, str) else json.dumps(payload))
        return {'GITHUB_ACTIONS': 'true', 'GITHUB_EVENT_PATH': str(event)}

    def test_visibility_is_read_from_the_event_payload_and_fails_closed(self):
        cases = (({'repository': {'private': True, 'visibility': 'private'}}, 'private'),
                 ({'repository': {'private': False, 'visibility': 'public'}}, 'public'),
                 ({'repository': {'private': False, 'visibility': 'internal'}}, 'internal'),
                 ({'repository': {'private': True}}, 'private'),
                 ({'repository': {'private': False}}, 'public'),
                 ({'repository': {'private': False, 'visibility': 'private'}}, 'unknown'),   # inconsistent
                 ({'repository': {'private': 'yes'}}, 'unknown'),
                 ({'repository': {}}, 'unknown'),
                 ({}, 'unknown'),
                 ('not json', 'unknown'),
                 (None, 'unknown'))                                                         # missing file
        for payload, expected in cases:
            with self.subTest(payload=payload):
                self.assertEqual(ke.repository_visibility(self.actions(payload)), expected)
        self.assertEqual(ke.repository_visibility({}), 'local')
        self.assertEqual(ke.repository_visibility({'GITHUB_ACTIONS': 'false'}), 'local')
        self.assertEqual(ke.repository_visibility({'GITHUB_ACTIONS': 'true'}), 'unknown')    # no event path

    def test_true_is_allowed_only_locally_or_in_a_private_repository(self):
        on = configuration(allow_sensitive_debug_logs=True)
        self.assertIs(ke.allow_sensitive_debug_logs(on, environ={}), True)
        self.assertIs(ke.allow_sensitive_debug_logs(on, environ=self.actions({'repository': {'private': True, 'visibility': 'private'}})), True)
        for payload in ({'repository': {'private': False, 'visibility': 'public'}}, {'repository': {'private': False, 'visibility': 'internal'}}, None):
            with self.subTest(payload=payload), self.assertRaisesRegex(ValueError, 'refused in a (public|internal|unknown) repository'):
                ke.allow_sensitive_debug_logs(on, environ=self.actions(payload))

    def test_false_and_omitted_never_consult_the_repository(self):
        public = self.actions({'repository': {'private': False, 'visibility': 'public'}})
        self.assertIs(ke.allow_sensitive_debug_logs(configuration(allow_sensitive_debug_logs=False), environ=public), False)
        self.assertIs(ke.allow_sensitive_debug_logs(configuration(), environ=public), False)
        with mock.patch.object(ke, 'repository_visibility', side_effect=AssertionError('consulted')):
            self.assertIs(ke.allow_sensitive_debug_logs(configuration(allow_sensitive_debug_logs=False)), False)

    def test_in_a_public_repository_the_start_fails_diagnostics_keep_masking_on_and_the_check_reports_it(self):
        public = self.actions({'repository': {'private': False, 'visibility': 'public'}})
        on = configuration(allow_sensitive_debug_logs=True)
        self.addCleanup(credential_redaction.set_sensitive_debug, False)
        with mock.patch.dict(os.environ, public), mock.patch.object(ke, 'load', return_value=on):
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                self.assertEqual(debug_logging_notice.main(), 1)                      # the start is refused before any resource exists
            self.assertIn('refused in a public repository', err.getvalue())
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertIs(credential_redaction.configure_or_protected(), False)   # a diagnostic still runs, masked
            self.assertIn('diagnostic masking stays ON', err.getvalue())
            self.assertIn('refused in a public repository', err.getvalue())
            self.assertFalse(credential_redaction.sensitive_debug_enabled())
            with self.assertRaises(ValueError):
                credential_redaction.configure(on)
            self.assertTrue(any('repository is public' in p for p in ke.check(on)))
            self.assertEqual(ke.check(configuration(allow_sensitive_debug_logs=False)), [])

    def test_in_a_private_repository_nothing_changes(self):
        private = self.actions({'repository': {'private': True, 'visibility': 'private'}})
        # Do not write the simulated private-run warning to the real CI job summary.
        private['GITHUB_STEP_SUMMARY'] = ''
        on = configuration(allow_sensitive_debug_logs=True)
        self.addCleanup(credential_redaction.set_sensitive_debug, False)
        with mock.patch.dict(os.environ, private), mock.patch.object(ke, 'load', return_value=on), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(debug_logging_notice.main(), 0)
            self.assertIs(credential_redaction.configure_or_protected(), True)
            self.assertEqual(ke.check(on), [])


if __name__ == '__main__':
    unittest.main()

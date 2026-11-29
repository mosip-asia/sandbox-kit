"""Redaction, size limits and failure isolation of the shared diagnostic helpers."""
from pathlib import Path
import sys
import json
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import diag_safety as ds

PEM = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n-----END RSA PRIVATE KEY-----'
JWT = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.c2lnbmF0dXJlLXNpZ25hdHVyZQ'
SAMPLES = {
    'private key': PEM, 'certificate': '-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIUabc\n-----END CERTIFICATE-----',
    'unterminated pem': '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC',
    'kubeconfig token': 'users:\n- user:\n    token: s3cr3t-token-value-12345',
    'kubeconfig key data': 'client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQo=',
    'password assignment': 'postgres_password=Hunter2Hunter2', 'json secret': '{"keycloak_admin_password": "AdminPassw0rd!"}',
    'bearer': 'Authorization: Bearer abcdefghijklmnop.qrstuv', 'jwt': 'id_token ' + JWT,
    'aws key': 'key AKIAIOSFODNN7EXAMPLE here', 'aws secret': 'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    'long blob': 'data ' + 'QUJD' * 40,
}
SECRETS = ['Hunter2Hunter2', 's3cr3t-token-value-12345', 'AdminPassw0rd!', 'AKIAIOSFODNN7EXAMPLE', 'wJalrXUtnFEMI', 'MIIEowIBAAKC', 'MIIDdzCCAl', 'MIIEvQIBADAN',
           'LS0tLS1CRUdJTiBSU0Eg', 'c2lnbmF0dXJl', 'abcdefghijklmnop', 'QUJDQUJD']


class Redaction(unittest.TestCase):
    def test_each_kind_of_secret_is_removed(self):
        for name, text in SAMPLES.items():
            with self.subTest(name):
                out = ds.redact(text)
                for secret in SECRETS:
                    self.assertNotIn(secret, out, name)

    def test_digests_and_commits_survive_redaction(self):
        digest, commit = 'a1' * 32, 'b2' * 20
        out = ds.redact('review_sha256=%s commit %s' % (digest, commit))
        self.assertIn(digest, out)
        self.assertIn(commit, out)

    def test_long_kubernetes_names_are_kept_but_base64_of_the_same_length_is_not(self):
        pod = 'istio-operator-5764799777f-6rpkw-with-a-rather-long-generated-suffix-abcdef01'
        self.assertGreaterEqual(len(pod), 60)
        self.assertEqual(ds.redact('pod %s phase=Running' % pod), 'pod %s phase=Running' % pod)
        blob = 'Qm9ndXNCYXNlNjRNYXRlcmlhbFRoYXRJc0xvbmdFbm91Z2hUb0xvb2tMaWtlQUtleU9yQ2VydA'
        self.assertGreaterEqual(len(blob), 60)
        self.assertEqual(ds.redact('data %s end' % blob), 'data <blob removed> end')
        self.assertEqual(ds.redact('x ' + 'zq' * 65 + ' y'), 'x ' + 'zq' * 65 + ' y')            # a lowercase run is an identifier shape, not base64
        self.assertIn('<blob removed>', ds.redact('k ' + 'ab12' * 32))                              # 128 hex characters: key material, not a digest
        self.assertIn('<blob removed>', ds.redact('k ' + 'Ab' * 40))
        self.assertIn('<blob removed>', ds.redact('k ' + 'ab+/' * 20))

    def test_url_query_and_fragment_are_removed_but_host_and_path_stay(self):
        out = ds.redact('GET https://iam.e1.example.org/auth/admin/master/console/?code=abc&state=xyz#/master 302')
        self.assertIn('https://iam.e1.example.org/auth/admin/master/console/', out)
        for leaked in ('code=abc', 'state=xyz', '#/master'):
            self.assertNotIn(leaked, out)
        self.assertEqual(ds.sanitize_url('https://u:p@iam.e1.example.org:8443/a/b?x=1#f'), 'https://iam.e1.example.org/a/b')
        self.assertEqual(ds.sanitize_url('not a url'), '')

    def test_private_paths_are_removed(self):
        for path in ('/home/runner/work/_temp/reference/stage.json', '/Users/someone/repo/x', '/etc/rancher/rke2/rke2.yaml', '/tmp/net-diagnostic-1/id'):
            out = ds.redact('reading %s now' % path)
            self.assertIn('<private path>', out)
            self.assertNotIn(path.split('/')[-1], out)

    def test_known_live_values_are_masked_wherever_they_appear(self):
        out = ds.redact('connect user=app pw=Zx9-live-secret-Q host=db', live_values=['Zx9-live-secret-Q', 'ab'])
        self.assertNotIn('Zx9-live-secret-Q', out)
        out2 = ds.redact('user=ab host=ab', live_values=['ab'])
        self.assertEqual(out2, 'user=ab host=ab')                                # a value under 6 characters is not used as a mask

    def test_ordinary_diagnostic_text_is_not_mangled(self):
        text = 'pod/postgres-0 Back-off restarting failed container reason=CrashLoopBackOff exit code 137 at 2026-11-21T10:00:00Z'
        self.assertEqual(ds.redact(text), text)


class StructuredRedaction(unittest.TestCase):
    LIVE = 'Zx9-live-secret-Q-value'

    def test_a_nested_credentials_object_no_longer_corrupts_the_json(self):
        raw = ds.cap_json({'bindings': {'credentials': {'source': 'protected store', 'present': ['keycloak_admin_password'], 'count': 1}},
                           'credentials': {'password': 'p"w', 'nested': {'token': 'abc'}}})
        parsed = json.loads(raw)                                       # the old post-serialization regex broke exactly this
        self.assertEqual(parsed['bindings']['credentials'], {'count': 1, 'present': ['keycloak_admin_password'], 'source': 'protected store'})
        self.assertEqual(parsed['credentials']['password'], '<redacted>')
        self.assertEqual(parsed['credentials']['nested']['token'], '<redacted>')

    def test_secret_named_leaves_are_replaced_whatever_their_type_and_arrays_are_walked(self):
        doc = {'password': 12345, 'api_key': ['a', 'b'], 'items': [{'secret': 'x', 'ok': 7}, {'token': None, 'name': 'n'}], 'pin_token': 9.5,
               'mixed': [1, 'two', {'client_key_data': 'LS0t', 'count': 3}], 'flag': True}
        parsed = json.loads(ds.cap_json(doc))
        self.assertEqual(parsed['password'], '<redacted>')
        self.assertEqual(parsed['api_key'], ['<redacted>', '<redacted>'])
        self.assertEqual(parsed['items'], [{'ok': 7, 'secret': '<redacted>'}, {'name': 'n', 'token': None}])
        self.assertEqual(parsed['pin_token'], '<redacted>')
        self.assertEqual(parsed['mixed'][2], {'client_key_data': '<redacted>', 'count': 3})
        self.assertEqual((parsed['mixed'][0], parsed['mixed'][1], parsed['flag']), (1, 'two', True))

    def test_a_nested_secret_cannot_hide_under_a_secret_named_container_with_an_innocent_key(self):
        parsed = json.loads(ds.cap_json({'credentials': {'db': 'hunter2-value', 'count': 2, 'present': ['a', 'b'], 'cert_sha256': 'a' * 64}}))
        self.assertEqual(parsed['credentials'], {'cert_sha256': 'a' * 64, 'count': 2, 'db': '<redacted>', 'present': ['a', 'b']})

    def test_live_values_are_masked_in_strings_and_keys_at_any_depth_and_the_json_still_parses(self):
        doc = {'a': {'log': 'connected with %s ok' % self.LIVE, 'list': ['x', '%s' % self.LIVE], self.LIVE: 'as a key'}}
        raw = ds.cap_json(doc, live_values=[self.LIVE])
        self.assertNotIn(self.LIVE.encode(), raw)
        parsed = json.loads(raw)
        self.assertIn('<live value>', parsed['a']['log'])
        self.assertEqual(parsed['a']['list'][0], 'x')

    def test_nonsecret_evidence_is_preserved_exactly(self):
        evidence = {'commit': 'e' * 40, 'review_sha256': 'a' * 64, 'at': '2026-11-21T10:00:00Z', 'n': 5, 'ratio': 0.5, 'ok': False,
                    'url': 'https://iam.e1.example.org/auth/admin/master/console/', 'list': [1, 2, 3], 'empty': {}, 'none': None}
        self.assertEqual(json.loads(ds.cap_json(evidence)), evidence)

    def test_strings_that_look_like_keys_inside_values_are_redacted_without_breaking_the_document(self):
        parsed = json.loads(ds.cap_json({'log': 'x\n%s\n"password": "p w"\n"quoted": "y"' % PEM}))
        self.assertNotIn('MIIEowIBAAKC', parsed['log'])
        self.assertIn('<pem removed>', parsed['log'])


class SecretShapes(unittest.TestCase):
    LOWER = 'hunterhunterhunterhunterhunterhunterhunterhunterhunter2secret'

    def test_a_boolean_or_number_under_a_secret_named_key_is_replaced_but_none_stays_none(self):
        parsed = json.loads(ds.cap_json({'password': True, 'secret': False, 'token': 0, 'api_key': 3.5, 'credentials': {'enabled': True, 'count': 2}, 'password_set': None}))
        self.assertEqual((parsed['password'], parsed['secret'], parsed['token'], parsed['api_key']), ('<redacted>',) * 4)
        self.assertEqual(parsed['credentials'], {'count': 2, 'enabled': '<redacted>'})         # an arbitrary boolean inside a secret object is not evidence
        self.assertIsNone(parsed['password_set'])

    def test_an_unknown_lowercase_secret_is_not_removed_by_patterns_which_is_why_public_fields_are_allowlisted(self):
        # The honest limit: this string has the shape of a Kubernetes name, so redaction keeps it. Nothing claims otherwise.
        self.assertEqual(ds.redact('value %s end' % self.LOWER), 'value %s end' % self.LOWER)
        # Known live values are masked wherever they appear, so the system's own generated secrets never survive.
        self.assertEqual(ds.redact('value %s end' % self.LOWER, live_values=[self.LOWER]), 'value <live value> end')
        self.assertNotIn(self.LOWER.encode(), ds.cap_json({'a': {'b': [self.LOWER]}}, live_values=[self.LOWER]))

    def test_public_fields_accept_only_their_own_shape_or_an_enumerated_value(self):
        self.assertEqual(ds.field('digest', 'a' * 64), 'a' * 64)
        self.assertEqual(ds.field('digest', self.LOWER), '?')
        self.assertEqual(ds.field('chain', 'chain-123456'), 'chain-123456')
        self.assertEqual(ds.field('chain', self.LOWER), '?')
        self.assertEqual(ds.field('int', '12'), '12')
        self.assertEqual(ds.field('int', self.LOWER), '?')
        self.assertEqual(ds.field('timestamp', '2026-11-21T10:00:00Z'), '2026-11-21T10:00:00Z')
        self.assertEqual(ds.field('enum', 'success', allowed={'success', 'failure'}), 'success')
        self.assertEqual(ds.field('enum', self.LOWER, allowed={'success', 'failure'}), '?')
        self.assertEqual(ds.field('label', None), '-')
        self.assertEqual(ds.field('no-such-kind', 'x'), '?')
        self.assertEqual(ds.short_digest('a' * 64), 'a' * 12)
        self.assertEqual(ds.short_digest(self.LOWER), '?')


class Bounds(unittest.TestCase):
    def test_lines_are_cut_and_the_dropped_count_is_reported(self):
        lines = ds.bound_lines('\n'.join('line %d %s' % (i, 'x' * 500) for i in range(300)), max_lines=10, max_line=40)
        self.assertEqual(len(lines), 11)
        self.assertIn('290 earlier line(s) not shown', lines[0])
        self.assertTrue(all(len(line) <= 60 for line in lines))
        self.assertIn('line 299', lines[-1])

    def test_a_public_summary_never_exceeds_its_limit_and_says_it_was_cut(self):
        text = ds.public_lines(['row %d %s' % (i, 'y' * 200) for i in range(500)], max_bytes=2000)
        self.assertLessEqual(len(text.encode()), 2000 + 60)
        self.assertIn('summary truncated', text)

    def test_an_oversized_document_becomes_a_digest_and_size_marker(self):
        raw = ds.cap_json({'blob': ['z' * 100] * 5000}, max_bytes=1000)
        self.assertLess(len(raw), 300)
        self.assertIn(b'"truncated": true', raw)
        self.assertIn(b'"sha256"', raw)
        small = ds.cap_json({'a': 1})
        self.assertIn(b'"a": 1', small)

    def test_the_document_is_redacted_before_it_is_stored(self):
        raw = ds.cap_json({'log': 'password=Hunter2Hunter2 and ' + PEM})
        self.assertNotIn(b'Hunter2Hunter2', raw)
        self.assertNotIn(b'MIIEowIBAAKC', raw)


class Isolation(unittest.TestCase):
    def test_a_failing_step_is_recorded_by_class_only_and_never_raises(self):
        recorder = ds.Recorder()
        def boom():
            raise RuntimeError('password=Hunter2Hunter2 leaked in the message')
        self.assertIsNone(recorder.run('read_events', boom))
        self.assertEqual(recorder.run('read_ok', lambda: 7), 7)
        recorder.skip('net_diag_mosip', 'diagnostic_mode_none')
        report = recorder.report()
        self.assertEqual(report['not_ok'], 2)
        text = str(report)
        self.assertNotIn('Hunter2', text)
        self.assertIn('error:runtimeerror', text)
        self.assertEqual(report['skipped_or_failed'], ['read_events:could_not_run', 'net_diag_mosip:skipped'])

    def test_labels_cannot_carry_values(self):
        self.assertEqual(ds.fixed_label('stage_apply'), 'stage_apply')
        self.assertEqual(ds.fixed_label('Has Spaces=secret'), 'unspecified')
        self.assertEqual(ds.fixed_label('x' * 200), 'unspecified')
        recorder = ds.Recorder()
        recorder.add('a step', 'ok')
        self.assertEqual(recorder.steps[0]['step'], 'step')
        with self.assertRaises(ValueError):
            recorder.add('x', 'weird')

    def test_baseexceptions_are_not_swallowed_so_cancellation_still_cancels(self):
        recorder = ds.Recorder()
        def cancelled():
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            recorder.run('step', cancelled)


if __name__ == '__main__':
    unittest.main()

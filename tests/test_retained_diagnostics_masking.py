"""What a failed stage retains and prints, in the default mode and in the unmasked diagnostic mode: secrets are masked, the error survives, nothing is cut.

REAL: the retention and masking code. SIMULATED: the log texts (shaped like Terraform, Helm, kubectl and PostgreSQL output) and the store."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import cluster_phase_diagnostics as diagnostics
import credential_redaction
import diag_safety
import redact_log

LIVE = 'Zq7-live-generated-value-91'
PEM = '-----BEGIN PRIVATE KEY-----\nMIIfake\nfake\n-----END PRIVATE KEY-----'
SECRETS = {
    'live value': 'psql: FATAL: password authentication failed for user "postgres" using %s' % LIVE,
    'assignment': 'db_user_password=Sup3rSecretValue and keycloak_admin_password: "An0therSecretValue"',
    'helm flag': 'running helm upgrade --password hunter2hunter2 now',
    'url password': 'connect postgres://mosip:UrlPassw0rd99@postgres:5432/mosip_master',
    'bearer': 'Authorization: Bearer abcdef123456.ghijkl',
    'jwt': 'token eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.c2lnbmF0dXJl',
    'aws key': 'using AKIAABCDEFGHIJKLMNOP for the call',
    'private key': PEM,
    'kubeconfig': '    client-key-data: TFMwdExTMUNSVWRKVGlCUVVrbFdRVlJGSUV0RldTMHRMUzB0Q2c9PWFiY2RlZmdoaWprbG1ub3A=',
}
HIDDEN = (LIVE, 'Sup3rSecretValue', 'An0therSecretValue', 'hunter2hunter2', 'UrlPassw0rd99', 'abcdef123456.ghijkl', 'eyJzdWIiOiJhZG1pbiJ9', 'AKIAABCDEFGHIJKLMNOP',
          'MIIfake', 'TFMwdExTMUNSVWRKVGlCUVVrbFdRVlJGSUV0RldT')
ERRORS = (
    'Error: unable to build kubernetes objects from release manifest: resource mapping not found for name: "public" namespace: "" from "": no matches for kind "Gateway"',
    'module.reference[0].module.external.kubernetes_secret_v1.postgres: Creating...',
    'module.reference[0].module.external.kubernetes_secret_v1.postgres: Creation complete after 1s [id=postgres/postgres-postgresql]',
    'Error: secrets "keycloak" is forbidden: User "system:serviceaccount:keycloak:default" cannot get resource',
    '  File "/home/runner/work/mosip-sandbox-kit/mosip-sandbox-kit/scripts/operations/reference_runtime.py", line 205, in invoke',
    'RuntimeError: Reviewed command failed: ensure CRDs are installed first',
    'see https://helm.sh/docs/troubleshooting/?section=timeout for context deadline exceeded',
    '    Container ID:   containerd://' + 'a1b2c3d4' * 8,
    'certThumbprint=' + 'A1B2C3D4' * 8 + ', uniqueIdentifier=C104B67E339',
    '    TokenExpirationSeconds:  3607',
    "      ARTEMIS_PASSWORD:      <set to the key 'artemis-password' in secret 'activemq'>  Optional: false",
)


# Every shape an independent review found passing through, each with the value that must not survive any of the three masking entry points.
V = 'Xq9secretVALUE77'
SHAPES = (
    'password = "old-%s" -> "%s"' % (V, V), '      ~ password = "a" -> "%s"' % V, 'password = "correct horse %s"' % V, 'password: |\n  %s\nnext: kept' % V,
    'password: >-\n  %s\n' % V, '- name: DB_PASSWORD\n  value: %s' % V, '{"name":"KEYCLOAK_ADMIN_PASSWORD","value":"%s"}' % V, '{\\"password\\":\\"%s\\"}' % V,
    "ALTER USER u WITH PASSWORD '%s';" % V, 'MINIO_ROOT_KEY: %s' % V, 's3_accesskey: %s' % V, 'SOFTHSM_PIN: %s' % V, 'redis://:%s@redis:6379' % V,
    'curl -u admin:%s https://host' % V, 'Cookie: KEYCLOAK_SESSION=%s; Path=/auth' % V, 'PresharedKey = %s' % V, 'token ghp_%s0000' % V,
    'K10' + 'ab12' * 8 + '::server:%s' % V, 'password: Reading%s' % V, 'password: Reading %s' % 'x' if False else 'password=Creating-%s' % V,
    'Authorization: Token %s' % V, '<password>%s</password>' % V, '--from-literal=pass=%s' % V, '"auth": "%s"' % V, 'dockerconfigjson: %s' % V,
    'MAIL_PASS: %s' % V, 'db.dbuser.pass: %s' % V, 'helm upgrade --set auth.pass=%s' % V, '  postgres-pass: %s' % V, 'password: ab;%s' % V,
    'postgresql://postgres:%s@db:5432/x' % V, 'mc alias set --password %s now' % V, 'GET https://h.example/o?X-Amz-Signature=%s&x=1' % V, '"passwords": ["%s", "%s"]' % (V, V),
    'RuntimeError: Reviewed command failed: password=%s postgres://u:%s@h' % (V, V),
    'host=db password=%s sslmode=require' % V.lower(), 'password: %s for user postgres' % V.lower(), 'DB_PASSWORD=%s ./run.sh' % V.lower(),
    '--password "%s"' % V, "--secret '%s'" % V, '["--password", "%s"]' % V, 'postgres://u:ab/%s@db' % V, 'postgres://u:ab@%s@db' % V,
    '"passwords": [\n "%s"\n]' % V, '[{"value":"%s","name":"DB_PASSWORD"}]' % V, '      DB_PASSWORD:  ab %s' % V, 'password = null -> "%s"' % V,
    'password = (sensitive value) -> "%s"' % V, 'password = "' + 'a' * 5000 + V + '"', 'password=ab,%s' % V,
    'password={noop}%s' % V, 'password: {noop}%s' % V, 'password=[%s]' % V, 'password=$(%s' % V, 'password=(%s)' % V, 'password=true.%s' % V, 'adminPassword:\n  %s' % V,
) + tuple('-----BEGIN PRIVATE KEY-----\n' + '\n'.join(prefix + line for line in ('A' * 64, V, '-----END PRIVATE KEY-----'))
          for prefix in ('[pod/container] ', '2026-11-27T10:00:00.000Z ', '- ', '| ')) + ('[p/c] -----BEGIN PRIVATE KEY-----\n[p/c] %s' % V,)
DIAGNOSTIC_TEXT = (
    'invalid token: signature is expired', 'secretName: keycloak-tls', 'password: <nil>', 'TokenException: ERR-401 Unauthorized',
    'error getting credential: exec: executable aws failed', '    TokenExpirationSeconds:  3607', '"automountServiceAccountToken": false', '"token": null',
    'password = (sensitive value)', 'at /home/runner/work/Sandbox-Kit/Sandbox-Kit/scripts/operations/reference_runtime.py',
    '  File "/home/runner/work/Sandbox-Kit/Sandbox-Kit/scripts/operations/ReferenceRuntime/very_long_directory_name_here/module.py", line 3',
    '{"workloads/main-kernel-keygen-0123456789abcdef-describe-of-the-failed-pod-log.txt": {"bytes": 1}}',
    'error: bad token: >', '    at line 1 cause=timeout', '    Error: REAL', '  Error reading secret: |', '   Error: REAL', 'x' * 500 + ' password: |', '    Error: REAL CAUSE',
    'token: Error from server', 'failed to fetch token: Post "https://h.example": dial tcp', 'request token: 401 Unauthorized', 'in get_secret: error',
    'secret: mosip-postgres not found', 'Waiting for secret: 3 of 4', 'invalid password: authentication failed', 'Unauthorized: token: expired.',
    '/var/lib/kubelet/pods/0/volumes/projected/token: permission denied',
    'error: expected "-----BEGIN CERTIFICATE-----" header', 'Error: THE REAL ERROR', '-----BEGIN PRIVATE KEY-----', 'Error: the line after a cut key block',
)


class Shapes(unittest.TestCase):
    def setUp(self):
        credential_redaction.set_sensitive_debug(False)

    def test_no_shape_keeps_its_value_in_retained_public_or_runtime_text(self):
        for shape in SHAPES:
            for name, call in (('protect', diag_safety.protect), ('redact', diag_safety.redact), ('mask', credential_redaction.mask)):
                with self.subTest(entry=name, shape=shape):
                    out = call(shape)
                    self.assertNotIn(V, out)
                    self.assertNotIn(V.lower(), out)

    def test_the_words_of_a_diagnostic_survive_and_nothing_after_a_header_is_lost(self):
        text = '\n'.join(DIAGNOSTIC_TEXT)
        self.assertEqual(diag_safety.protect(text).replace('<pem removed>', '-----BEGIN PRIVATE KEY-----'), text)

    def test_a_cut_key_block_loses_only_its_base64_lines(self):
        text = '-----BEGIN PRIVATE KEY-----\nMIIabc%s\nMIIdef==\nError: still here' % V
        self.assertEqual(diag_safety.protect(text), '<pem removed>\nError: still here')

    def test_masked_json_still_parses(self):
        rows = [{'message': 'cannot read secret: "mosip/db" not found', 'token': None, 'credentials': [], 'automountServiceAccountToken': False,
                 'password': 12345678, 'note': 'password=abc"def'}]
        text = json.dumps(rows)
        out = diag_safety.protect(text)
        self.assertEqual(len(json.loads(out)), 1)
        self.assertNotIn('12345678', out)

    def test_serialized_events_still_parse_after_masking(self):
        rows = [{'message': message} for message in ('Get "https://iam.example/cb?code=abc": dial tcp: timeout', 'ran --token abc"x" now', 'Set-Cookie: a=b"c',
                                                     'body {"token": 5} rejected', 'run -u admin:pw"x', 'secret: [\n"a"]')]
        for call in (diag_safety.protect, diag_safety.redact):
            self.assertEqual(len(json.loads(call(json.dumps(rows)))), len(rows))

    def test_a_known_credential_is_masked_however_it_is_spelled_and_descriptive_values_stay(self):
        document = {'external_credentials': {'postgres_root_password': 'huntertwo', 'esignet.captcha.secret.key': 'plain-words-only', 'pin': '9182',
                                             'database_user': 'postgres'},
                    'secret': {'name': 'keycloak', 'namespace': 'keycloak', 'path': '/etc/mosip/key'}, 'credential': '/v1/credential'}
        values = credential_redaction.values_by_secret_name(document)
        self.assertEqual(set(values), {'huntertwo', 'plain-words-only', '9182'})
        raw = b'password is huntertwo; huntertwo plain-words-only pin 9182 at 19182; pod keycloak-0: postgres refused'
        out = diagnostics.protect_files({'s': raw}, values)['s'].decode()
        self.assertEqual(out, 'password is <redacted>; <live value> <live value> pin <live value> at 19182; pod keycloak-0: postgres refused')

    def test_every_value_under_a_credential_parent_is_collected_and_a_label_never_hides_a_secret(self):
        for document in ({'db_passwords': {'admin': V}}, {'passwords': {'keycloak_user': V}}, {'tokens': {'admin': V}}, {'api_keys': {'key': V}},
                         {'private_keys': {'key': V}}, {'credential': {'value': V}}, {'client_secret_data': {'value': V}}, {'authorization': {'value': V}},
                         {'secrets': {'keycloak-database': V}}, {'secret': {'data': {'admin_user': V}}}, {'db_user_passwords': {'mosip_user': V}},
                         {'external_credentials': {'database': V}}, {'client_secrets': {'mosip-regproc-service': V}}, {'secret_id': V},
                         {'hsm_pin': {'value': V}}, {'misp_license_key': {'value': V}}):
            with self.subTest(document=list(document)):
                self.assertEqual(credential_redaction.values_by_secret_name(document), (V,))
        self.assertEqual(credential_redaction.values_by_secret_name({'hsm_pin': {'value': 91827364}}), ('91827364',))
        self.assertEqual(credential_redaction.marked_values((V, 'true')), (V,))
        self.assertEqual(credential_redaction.values_by_secret_name({'existingSecretPasswordKey': 'redis-password', 'passwordKey': 'password'}), ())
        for text in ('Error: password=%s', '{"password": "%s"}'):
            out = diag_safety.protect(text % 'Zq81hunter2', ('password', 'token'))
            self.assertNotIn('Zq81hunter2', out)
        self.assertEqual(json.loads(diag_safety.protect('{"a": [-91827364, 5], "b": [91827364]}', ('91827364',))), {'a': ['<live value>', 5], 'b': ['<live value>']})
        for text in ('Error: waiting for Secret: timed out', 'kubernetes_secret.db: Creation errored', 'KER-KMA-004: invalid token: JWT expired',
                     'could not read secret: open /var/run/x: no such file'):
            self.assertEqual(diag_safety.protect(text), text)

    def test_key_and_id_under_a_credential_parent_are_masked_in_retained_files_and_in_the_public_tail(self):
        document = {'client_secret': {'key': 'huntertwo', 'id': 'plainidvalue', 'primary': 'otherplain', 'name': 'keycloak', 'path': '/etc/mosip'},
                    'env': [{'valueFrom': {'secretKeyRef': {'name': 'keycloak', 'key': 'admin-password'}}}], 'secret': {'name': 'conf', 'key': 'tls.crt'},
                    'route': {'key': 'ordinary', 'id': 'route-one'}}
        self.assertEqual(set(credential_redaction.values_by_secret_name(document)), {'huntertwo', 'plainidvalue', 'otherplain'})
        raw = 'Error: login huntertwo and plainidvalue refused; huntertwo otherplain keycloak ordinary tls.crt'
        with tempfile.TemporaryDirectory() as tmp:
            reference = Path(tmp) / 'reference'
            reference.mkdir()
            data = json.dumps({'external_credentials': {}, **document}).encode()
            path = reference / 'main.tfvars.json'
            path.write_bytes(data)
            path.chmod(0o600)
            review = reference / 'stage.json'
            review.write_text(json.dumps({'stages': {'platform': {'tfvars_path': str(path), 'tfvars_sha256': hashlib.sha256(data).hexdigest()}}}))
            with patch.object(diagnostics, 'read_bound', side_effect=lambda p, *a, **k: Path(p).read_bytes()):
                values = diagnostics.credential_values(review, 'platform')
            retained = diagnostics.protect_files({'stage.log': raw.encode()}, values)['stage.log'].decode()
            log = Path(tmp) / 'stage.log'
            log.write_text(raw)
            out = io.StringIO()
            with patch.dict('os.environ', {'RUNNER_TEMP': tmp}), contextlib.redirect_stdout(out), \
                    patch.object(credential_redaction, 'configure_or_protected', return_value=False):
                self.assertEqual(redact_log.main(['--lines', '5', str(log)]), 0)
        for text in (retained, out.getvalue()):
            for secret in ('huntertwo', 'plainidvalue', 'otherplain'):
                self.assertNotIn(secret, text)
            self.assertIn('keycloak ordinary tls.crt', text)

    def test_nested_values_under_a_secret_name_are_masked_and_their_labels_stay(self):
        for text in ('{"credentials": [{"type": "password", "value": "%s"}]}' % V, '{"secret": {"data": {"admin": "%s"}}}' % V,
                     'credentials = {\n  "admin" = "%s"\n}' % V, json.dumps({'message': json.dumps({'credentials': {'a': {'b': V}}})}),
                     '{"type":"password","value":"%s"}' % V, 'kcadm.sh set-password --new-password %s' % V, 'x --client-secret=%s' % V,
                     "CREATE USER u PASSWORD E'%s'" % V, 'mosip-esignet-misp-key: %s' % V, 'the password is %s' % V):
            for call in (diag_safety.protect, diag_safety.redact):
                with self.subTest(text=text):
                    out = call(text)
                    self.assertNotIn(V, out)
                    if text.startswith('{'):
                        json.loads(out)
        self.assertIn('"type": "password"', diag_safety.protect('{"credentials": [{"type": "password", "value": "%s"}]}' % V))

    def test_empty_strings_brackets_in_strings_and_mixed_entries_do_not_unbalance_a_structure(self):
        for text in ('{"credentials": {"previous": "", "password": "%s"}}' % V, '{"secret": {"annotation": "", "token": "%s"}}' % V,
                     '{"secret": {"a": "]", "b": 5, "z": "%s"}}' % V, '{"secret": {"a": "}", "z": "%s"}}' % V, 'credentials = {\n  "a" = "x"\n  password = %s\n}' % V,
                     'secret: {"a": "b", password: %s}' % V, "secret: {\n 'admin': '%s' }" % V, '{"secret": {"user": "abc", "pin": 918273645}}',
                     json.dumps({'secret': {'k%d' % n: V for n in range(900)}})):
            for call in (diag_safety.protect, diag_safety.redact):
                with self.subTest(text=text[:80]):
                    out = call(text)
                    self.assertNotIn(V, out)
                    self.assertNotIn('918273645', out)
                    if text.startswith('{'):
                        json.loads(out)
        kept = diag_safety.protect('failed to refresh token: {"error":"invalid_grant","error_description":"Session not active"}')
        self.assertIn('invalid_grant', kept)
        self.assertIn('Session not active', kept)

    def test_flags_numbers_and_descriptions_are_never_collected_and_numeric_pins_keep_json_valid(self):
        document = {'id.token.as.detached.signature': 'false', 'token_bucket': {'fill_interval': '50ms', 'max_tokens': 100},
                    'Secret/config-server/s3': {'target': 'config-server'}, 'credential': {'priority': -8, 'resources.requests.cpu': '30m'},
                    'credentials': {'security-pin': '3607', 'api': 'keyed-by-container'}}
        values = credential_redaction.values_by_secret_name(document)
        self.assertEqual(set(values), {'3607', 'keyed-by-container'})
        out = diag_safety.protect('[{"ok": true, "exitCode": 3607, "note": "pin 3607, port 36070, v1.3607"}]', values)
        self.assertEqual(json.loads(out)[0]['ok'], True)
        self.assertEqual(json.loads(out)[0]['note'], 'pin <live value>, port 36070, v1.3607')

    def test_one_line_json_is_not_broken_by_a_string_that_ends_like_an_assignment(self):
        for text in ('{"msg": "Enter password: ", "error": "REAL CAUSE"}', '{"msg": "empty token=", "error": "REAL CAUSE"}', '["--password ", "REAL CAUSE"]'):
            out = diag_safety.protect(text)
            json.loads(out)
            self.assertIn('REAL CAUSE', out)

    def test_a_large_log_of_awkward_tokens_is_handled_quickly(self):
        for unit in ('a.', 'a-', 'a"', 'org.x.', 'eyJ', 'password.', 'token_', '://a', 'https://a', '-----BEGIN X-----\n', 'pass: ', '<', '\\"', 'name: password\n', 'secret ', 'password', 'password:\n  ', 'a://b:c@', '"value":"x",', '[p] -----BEGIN X-----\n[p] AA\n', 'DB_PASSWORD: ', 'secret: [', '--token "', 'secret: {"', 'secret: {"a":', 'credentials: [{', '{"secret": {', 'password is ', '"type":"password",'):
            text = unit * (400000 // len(unit))
            for call in (diag_safety.protect, diag_safety.redact, credential_redaction.mask):
                with self.subTest(unit=unit, call=call.__name__):
                    started = time.monotonic()
                    call(text)
                    self.assertLess(time.monotonic() - started, 8)


class Default(unittest.TestCase):
    def setUp(self):
        credential_redaction.set_sensitive_debug(False)
        self.addCleanup(credential_redaction.set_sensitive_debug, False)
        self.text = '\n'.join(list(SECRETS.values()) + list(ERRORS) + ['line %d of context' % n for n in range(5000)])

    def test_retained_files_lose_every_secret_and_keep_every_error_line(self):
        out = diagnostics.protect_files({'stage.log': self.text.encode()}, (LIVE,))['stage.log'].decode()
        for secret in HIDDEN:
            self.assertNotIn(secret, out)
        for line in ERRORS:
            self.assertIn(line, out)
        self.assertIn('line 0 of context', out)                                  # whole: nothing is cut to a tail
        self.assertIn('line 4999 of context', out)
        self.assertIn('password authentication failed for user "postgres"', out)

    def test_masking_twice_changes_nothing_more(self):
        once = diag_safety.protect(self.text, (LIVE,))
        self.assertEqual(diag_safety.protect(once, (LIVE,)), once)

    def test_the_command_line_retains_and_prints_only_masked_text(self):
        retained, printed = {}, []
        with patch.object(diagnostics, 'collect_diagnostics', return_value={'stage.log': self.text.encode()}), \
                patch.object(diagnostics, 'retain_diagnostics', side_effect=lambda *a, **k: retained.update(a[4]) or {}), \
                patch.object(diagnostics, 'credential_values', return_value=(LIVE,)), patch.object(diagnostics.dispatch, 'authorization_store', return_value=None), \
                patch.object(credential_redaction, 'configure', return_value=False), \
                patch('builtins.print', side_effect=lambda *a, **k: printed.append(' '.join(map(str, a)))):
            diagnostics.main(['--environment', 'sandboxkit', '--chain-id', 'chain-1', '--stage', 'mosip', '--attempt', '1', '--work', '/nonexistent'])
        everything = b''.join(retained.values()).decode() + '\n'.join(printed)
        for secret in HIDDEN:
            self.assertNotIn(secret, everything)
        self.assertIn('no matches for kind "Gateway"', everything)
        signature = json.loads(retained[diagnostics.mosip_recovery.SIGNATURE_FILE])
        self.assertTrue(signature['lines'])                                      # recovery still has something to compare


class UnmaskedMode(unittest.TestCase):
    def test_the_explicit_mode_keeps_the_bytes(self):
        credential_redaction.set_sensitive_debug(True)
        self.addCleanup(credential_redaction.set_sensitive_debug, False)
        raw = ('\n'.join(SECRETS.values())).encode()
        self.assertEqual(diagnostics.protect_files({'stage.log': raw}, (LIVE,)), {'stage.log': raw})


if __name__ == '__main__':
    unittest.main()

"""register-id face login (steps 3 and 4 of the pinned kit-keycloak-setup.md): the jar copy into the running Keycloak pod and the browser flow of realm register-id.

REAL: the tool's logic. SIMULATED: Keycloak 16's authentication admin API (flows, executions, configs, realm binding, server info) and kubectl."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import unittest.mock
import urllib.parse

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/diagnostics'), str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]
import app_register_id as app

ENVIRONMENT, DOMAIN = 'e1', 'e1.example.org'
JAR = b'jar bytes'
SETTINGS = {'appBase': 'https://register.' + DOMAIN, 'appInternalBase': 'http://register-id.register-id', 'redeemSecret': 's3cret'}


class FakeKeycloak(app.Keycloak):
    """Keeps flows as Keycloak 16 does: a flow alias holds executions; a sub-flow is an execution that points at another flow."""
    def __init__(self, provider_loaded_after=0):
        self.flows, self.configs, self.realm = {}, {}, {'realm': app.APP_REALM, 'browserFlow': 'browser', 'attributes': {app.LABEL_OWNER: ENVIRONMENT}}
        self.writes, self.polls, self.loaded_after, self.ids = [], 0, provider_loaded_after, 0

    def _id(self):
        self.ids += 1
        return 'id-%d' % self.ids

    def rows(self, alias, level=0):
        out = []
        for row in self.flows[alias]:
            out.append(dict(row, level=level))
            if row.get('authenticationFlow'):
                out += self.rows(row['displayName'], level + 1)
        return out

    def provider_loaded(self, provider):
        self.polls += 1
        return provider == app.FACE_PROVIDER and self.polls > self.loaded_after

    def check_owned(self, environment):
        return True

    def call(self, method, path, document=None, expected=(200,), realm=app.REALM):
        assert realm == app.APP_REALM, 'only realm register-id may be used'
        if method != 'GET':
            self.writes.append((method, path))
        parts = [urllib.parse.unquote(p) for p in path.split('/') if p]
        if path == '' and method == 'GET':
            return dict(self.realm)
        if path == '' and method == 'PUT':
            self.realm.update(document)
            return None
        if parts == ['authentication', 'flows'] and method == 'GET':
            return [{'alias': alias} for alias in self.flows]
        if parts == ['authentication', 'flows'] and method == 'POST':
            self.flows[document['alias']] = []
            return None
        if parts[:2] == ['authentication', 'flows'] and parts[3:] == ['executions'] and method == 'GET':
            return self.rows(parts[2])
        if parts[:2] == ['authentication', 'flows'] and parts[3:] == ['executions'] and method == 'PUT':
            for flow in self.flows.values():
                for row in flow:
                    if row['id'] == document['id']:
                        row['requirement'] = document['requirement']
            return None
        if parts[:2] == ['authentication', 'flows'] and parts[3:] == ['executions', 'execution']:
            self.flows[parts[2]].append({'id': self._id(), 'providerId': document['provider'], 'requirement': 'DISABLED', 'authenticationFlow': False})
            return None
        if parts[:2] == ['authentication', 'flows'] and parts[3:] == ['executions', 'flow']:
            self.flows[document['alias']] = []
            self.flows[parts[2]].append({'id': self._id(), 'displayName': document['alias'], 'requirement': 'DISABLED', 'authenticationFlow': True})
            return None
        if parts[:2] == ['authentication', 'executions'] and parts[3:] == ['config']:
            config_id = self._id()
            self.configs[config_id] = {'id': config_id, 'alias': document['alias'], 'config': dict(document['config'])}
            for flow in self.flows.values():
                for row in flow:
                    if row['id'] == parts[2]:
                        row['authenticationConfig'] = config_id
            return None
        if parts[:2] == ['authentication', 'config'] and method == 'GET':
            return json.loads(json.dumps(self.configs[parts[2]]))
        if parts[:2] == ['authentication', 'config'] and method == 'PUT':
            self.configs[parts[2]] = document
            return None
        raise AssertionError('unexpected call %s %s' % (method, path))


class FakeCluster:
    def __init__(self, pods=('keycloak-0',), present=b''):
        self.pods, self.file, self.commands, self.failed = pods, present, [], False

    def namespace(self, environment):
        return {'metadata': {}}

    def existing_secrets(self, reader=None, check=True):
        assert reader == self.admin
        return {'FACE_LOGIN_REDEEM_SECRET': 's3cret'}

    def admin(self, *argv, data=None, check=True):
        self.commands.append(argv)
        if argv[:2] == ('get', 'pods'):
            items = [{'metadata': {'name': name}, 'status': {'phase': 'Running'}, 'spec': {'containers': [{'name': 'keycloak'}]}} for name in self.pods]
            return 0, json.dumps({'items': items}).encode(), b''
        if argv[0] == 'exec' and 'sha256sum' in argv:
            if not self.file:
                return 1, b'', b'No such file'
            return 0, (hashlib.sha256(self.file).hexdigest() + '  ' + app.FACE_JAR_PATH).encode(), b''
        if argv[0] == 'exec' and 'test' in argv:
            return (0 if self.failed else 1), b'', b''
        if argv[0] == 'exec' and '-i' in argv:
            assert '.part' in argv[argv.index('-c', argv.index('sh')) + 1]
            self.file = data
            return 0, b'', b''
        raise AssertionError(argv)


class FakeResponse:
    def __init__(self, body=b'', status=200):
        self.body, self.status = body, status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return self.body


class FaceLogin(unittest.TestCase):
    def run_face(self, cluster=None, keycloak=None, jar=JAR):
        cluster, keycloak = cluster or FakeCluster(), keycloak or FakeKeycloak()
        opened = []

        def opener(request, timeout=None):
            opened.append(request.full_url)
            return FakeResponse(jar) if request.full_url.endswith('.jar') else FakeResponse(b'js')
        with tempfile.TemporaryDirectory() as work, unittest.mock.patch.object(app, 'state', return_value={'deployments': {app.APP: {}}}), \
                unittest.mock.patch.dict(app.FACE_JAR, sha256=hashlib.sha256(JAR).hexdigest()):
            result = app.face_login(cluster, keycloak, ENVIRONMENT, DOMAIN, Path(work), opener=opener, sleep=lambda s: None)
        return result, cluster, keycloak, opened

    def test_a_first_run_installs_the_jar_and_builds_the_flow_of_step_4(self):
        result, cluster, keycloak, opened = self.run_face(keycloak=FakeKeycloak(provider_loaded_after=2))
        self.assertEqual(result, {'jar': 'installed', 'provider': 'loaded', 'flow': 'created', 'config': 'created', 'binding': 'set', 'face_script_http': 200})
        self.assertEqual(cluster.file, JAR)
        self.assertEqual(sorted((r['level'], r.get('providerId') or r['displayName'], r['requirement']) for r in keycloak.rows(app.FACE_FLOW)),
                         [(0, 'auth-username-form', 'REQUIRED'), (0, 'register id face or password', 'REQUIRED'),
                          (1, 'auth-password-form', 'ALTERNATIVE'), (1, 'register-id-face-login', 'ALTERNATIVE')])
        self.assertEqual(list(keycloak.configs.values())[0], {'id': 'id-5', 'alias': 'register-id face login', 'config': SETTINGS})
        self.assertEqual(keycloak.realm['browserFlow'], 'register id face')
        self.assertIn('https://register.e1.example.org/keycloak-face/register-id-face.js', opened)

    def test_a_second_run_changes_nothing(self):
        _, cluster, keycloak, _ = self.run_face()
        keycloak.writes.clear()
        result, _, _, opened = self.run_face(cluster=cluster, keycloak=keycloak)
        self.assertEqual(result, {'jar': 'already_present', 'provider': 'loaded', 'flow': 'present', 'config': 'unchanged', 'binding': 'unchanged',
                                  'face_script_http': 200})
        self.assertEqual(keycloak.writes, [])
        self.assertFalse(any(url.endswith('.jar') for url in opened))

    def test_a_changed_secret_is_updated_in_place(self):
        _, cluster, keycloak, _ = self.run_face()
        next(iter(keycloak.configs.values()))['config']['redeemSecret'] = 'old'
        result, _, _, _ = self.run_face(cluster=cluster, keycloak=keycloak)
        self.assertEqual(result['config'], 'updated')
        self.assertEqual(next(iter(keycloak.configs.values()))['config'], SETTINGS)

    def test_a_jar_with_another_checksum_is_never_copied(self):
        cluster = FakeCluster()
        with self.assertRaisesRegex(app.Refused, 'face_jar_checksum_mismatch'):
            self.run_face(cluster=cluster, jar=b'something else')
        self.assertFalse(any('-i' in argv for argv in cluster.commands))

    def test_no_keycloak_pod_or_two_of_them_is_refused(self):
        for pods in ((), ('keycloak-0', 'keycloak-1')):
            with self.subTest(pods=pods), self.assertRaisesRegex(app.Refused, 'keycloak_pod_not_exactly_one'):
                self.run_face(cluster=FakeCluster(pods=pods))

    def test_a_provider_that_never_loads_stops_before_the_flow(self):
        keycloak = FakeKeycloak(provider_loaded_after=10 ** 6)
        with self.assertRaisesRegex(app.Refused, 'face_provider_not_loaded'):
            self.run_face(keycloak=keycloak)
        self.assertEqual(keycloak.flows, {})

    def test_a_jar_keycloak_refused_is_reported_and_the_flow_is_not_touched(self):
        cluster, keycloak = FakeCluster(present=JAR), FakeKeycloak(provider_loaded_after=10 ** 6)
        cluster.failed = True
        with self.assertRaisesRegex(app.Refused, 'face_jar_failed_to_deploy'):
            self.run_face(cluster=cluster, keycloak=keycloak)
        self.assertEqual(keycloak.flows, {})

    def test_a_flow_of_that_name_with_other_steps_is_left_alone(self):
        keycloak = FakeKeycloak()
        keycloak.flows[app.FACE_FLOW] = [{'id': 'x', 'providerId': 'auth-otp-form', 'requirement': 'REQUIRED', 'authenticationFlow': False}]
        with self.assertRaisesRegex(app.Refused, 'keycloak_face_flow_has_other_steps'):
            self.run_face(keycloak=keycloak)
        self.assertEqual(keycloak.writes, [])
        self.assertEqual(keycloak.realm['browserFlow'], 'browser')

    def test_it_needs_the_v010_deploy_first(self):
        keycloak = FakeKeycloak()
        keycloak.check_owned = lambda environment: False
        with self.assertRaisesRegex(app.Refused, 'register_id_realm_missing_deploy_first'):
            self.run_face(keycloak=keycloak)

    def test_the_workflow_offers_it_and_runs_it_under_the_environment_guard(self):
        text = (KIT / '.github/workflows/sandbox-kit-app-update.yml').read_text()
        self.assertIn('          - face-login\n', text)
        self.assertIn('^(check|deploy|face-login|rollback|status)$', text)
        self.assertIn('face-login', app.CHANGES)


if __name__ == '__main__':
    unittest.main()

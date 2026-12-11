"""DEV register-id iteration: pinned inputs, the gate, ownership, permissions, routing, Helm releases, diagnostics and removal.

REAL: the tool's logic, the vendored chart files and their digests, the workflow text and (where the locked Helm binary is present) rendering the real chart.
SIMULATED: kubectl and Helm (a stand-in that keeps namespaces, secrets and releases and records which kubeconfig ran each command), Keycloak's admin API, the
chain and ownership records and the site's health answers. The throwaway-cluster rehearsal (app_register_id_kind.py) runs the same code against real ones."""
import base64
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import urllib.error
import urllib.parse

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/diagnostics'), str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation'), str(KIT / 'tests')]
import app_register_id as app
import workflow_graph

HELM = next((path for path in (KIT / 'private/upstream-artifacts').glob('helm-v3.15.4-*') if path.is_file() and ('darwin' if sys.platform == 'darwin' else 'linux') in path.name),
            None) if (KIT / 'private/upstream-artifacts').is_dir() else None
ENVIRONMENT, DOMAIN = 'e1', 'e1.example.org'
TEST_PASSWORD = b''.join((b'Zq81', b'hunter2', b'secret'))


class Tools:
    """Stands in for subprocess.run: kubectl and Helm, with just enough state."""
    def __init__(self):
        self.calls, self.namespace, self.secret, self.releases, self.missing, self.fail = [], None, {}, [], set(), set()

    def __call__(self, argv, input=None, capture_output=True, timeout=None):
        binary, config = argv[0], Path(argv[2]).name
        rest = [a for a in argv[3:] if not a.startswith('--request-timeout')]
        if binary == 'helm':
            rest = rest[2:]
        self.calls.append((binary, config, tuple(rest), (input or b'').decode()))
        done = lambda code=0, out=b'', err=b'': types.SimpleNamespace(returncode=code, stdout=out, stderr=err)
        if rest[0] in self.fail:
            return done(1, b'', b'Error: failed password=' + TEST_PASSWORD)
        if binary == 'helm':
            if rest[0] == 'upgrade':
                for row in self.releases:
                    row['status'] = 'superseded'
                self.releases.append({'revision': len(self.releases) + 1, 'status': 'deployed', 'description': 'Upgrade complete'})
            if rest[0] == 'rollback':
                self.releases.append({'revision': len(self.releases) + 1, 'status': 'deployed', 'description': 'Rollback to ' + rest[2]})
            if rest[0] == 'uninstall':
                self.releases = []
            if rest[0] == 'history':
                return done(0, json.dumps(self.releases).encode()) if self.releases else done(1, b'', b'release: not found')
            return done()
        if rest[0] == 'get' and rest[-2:] == ['-o', 'name']:
            return done(1 if tuple(rest[1:-2]) in self.missing else 0, b'service/x')
        if rest[:3] == ['get', 'namespace', app.NAMESPACE]:
            return done(0, json.dumps(self.namespace).encode() if self.namespace else b'')
        if rest[:3] == ['get', 'secret', app.SECRET]:
            return done(0, json.dumps({'data': self.secret}).encode() if self.secret else b'')
        if rest[0] == 'create' and rest[1] == 'token':
            return done(0, b'short-lived-token\n')
        if rest[:2] == ['config', 'view']:
            return done(0, json.dumps({'clusters': [{'name': 'c', 'cluster': {'server': 'https://10.0.0.2:6443'}}]}).encode())
        if rest[0] == 'apply':
            for row in [json.dumps(item) for item in json.loads(input or b'{"items": []}')['items']]:
                item = json.loads(row)
                if item['kind'] == 'Namespace':
                    self.namespace = item
                if item['kind'] == 'Secret' and item['metadata']['name'] == app.SECRET:
                    self.secret = item['data']
            return done()
        if rest[:2] == ['delete', 'namespace']:
            self.namespace, self.secret, self.releases = None, {}, []
            return done()
        if rest[0] == 'get' and rest[1].startswith('deployments,pods,gateways'):
            return done(0, json.dumps({'items': [{'kind': 'Deployment', 'metadata': {'name': app.APP}, 'status': {'readyReplicas': 1},
                                                  'spec': {'replicas': 1, 'template': {'spec': {'containers': [{'name': 'register-id', 'image': 'i@sha256:x'}]}}}}]}).encode())
        return done(0, b'log line with live value SEEN-value')


class Admin:
    """Enough of Keycloak's admin API: realms, and in each realm its clients keyed by client ID."""
    def __init__(self):
        self.realms = {'mosip': {'realm': 'mosip'}}
        self.clients = {'mosip': {name: {'id': 'c-' + name, 'clientId': name} for name in ('mosip-regproc-client', 'realm-management')}}
        self.roles = {'mosip': set()}                 # the mosip realm answers any role, like the deployment's
        self.calls, self.client_roles, self.realm_roles, self.mappers = [], [], [], []

    def __call__(self, request, timeout=None):
        url = urllib.parse.urlsplit(request.full_url)
        path, method = url.path.split('/auth', 1)[1], request.get_method()
        self.calls.append((method, path))
        body = request.data
        if path.endswith('/protocol/openid-connect/token'):
            return self.answer(200, {'access_token': 't'})
        if path == '/admin/realms' and method == 'POST':
            item = json.loads(body)
            self.realms[item['realm']] = item
            self.clients[item['realm']] = {'realm-management': {'id': 'c-realm-management', 'clientId': 'realm-management'}}
            self.roles[item['realm']] = set()
            return self.answer(201, None)
        realm, _, rest = path.removeprefix('/admin/realms/').partition('/')
        path = '/' + rest if rest else ''
        if realm not in self.realms:
            return self.answer(404, None)
        clients = self.clients[realm]
        if path == '' and method == 'PUT':                    # like Keycloak: the attributes sent replace the realm's attributes
            self.realms[realm] = dict(self.realms[realm], **json.loads(body))
            return self.answer(204, None)
        if path == '':
            return self.answer(200, self.realms[realm])
        if method == 'GET' and path == '/clients':
            wanted = urllib.parse.parse_qs(url.query)['clientId'][0]
            return self.answer(200, [clients[wanted]] if wanted in clients else [])
        if method == 'POST' and path == '/clients':
            item = json.loads(body)
            clients[item['clientId']] = dict(item, id='c-' + item['clientId'])
            return self.answer(201, None)
        if path.endswith('/protocol-mappers/models'):
            if method == 'GET':
                return self.answer(200, [m for r, c, m in self.mappers if (r, c) == (realm, path.split('/')[2])])
            self.mappers.append((realm, path.split('/')[2], json.loads(body)))
            return self.answer(201, None)
        if method == 'PUT':
            item = json.loads(body)
            clients[item['clientId']] = item
            return self.answer(204, None)
        if method == 'DELETE':
            ident = path.rsplit('/', 1)[1]
            self.clients[realm] = {k: v for k, v in clients.items() if v['id'] != ident}
            return self.answer(204, None)
        if path.endswith('/service-account-user'):
            return self.answer(200, {'id': 'user-of-' + path.split('/')[2]})
        if method == 'POST' and path == '/roles':
            self.roles[realm].add(json.loads(body)['name'])
            return self.answer(201, None)
        if path.startswith('/roles/'):
            name = path.rsplit('/', 1)[1]
            if realm != 'mosip' and name not in self.roles[realm]:
                return self.answer(404, None)
            return self.answer(200, {'id': name, 'name': name})
        if '/clients/' in path and '/roles/' in path:
            return self.answer(200, {'id': path.rsplit('/', 1)[1], 'name': path.rsplit('/', 1)[1]})
        if path.endswith('/role-mappings/realm'):
            self.realm_roles += [(path.split('/')[2], role['name']) for role in json.loads(body)]
            return self.answer(204, None)
        if '/role-mappings/clients/' in path:
            self.client_roles += [(realm, path.split('/')[2], role['name']) for role in json.loads(body)]
            return self.answer(204, None)
        raise AssertionError((method, realm, path))

    @staticmethod
    def answer(status, document):
        class Response(io.BytesIO):
            def __enter__(inner):
                return inner

            def __exit__(inner, *a):
                return False
        response = Response(b'' if document is None else json.dumps(document).encode())
        response.status = status
        return response


def site(status=200):
    def opener(request, timeout=None):
        if status != 200:
            raise urllib.error.HTTPError(request.full_url, status, 'no', {}, io.BytesIO())
        return Admin.answer(200, {'status': 'ok', 'checks': {'redis': 'ok', 'config': 'ok'}})
    return opener


class Pins(unittest.TestCase):
    def test_the_vendored_chart_is_exactly_the_recorded_one(self):
        manifest = app.pin()
        self.assertRegex(manifest['source']['commit'], r'^[0-9a-f]{40}$')
        self.assertRegex(manifest['image']['digest'], r'^sha256:[0-9a-f]{64}$')
        self.assertIn('@sha256:', manifest['redis']['image'])
        for change in ('edit', 'add'):
            with self.subTest(change), tempfile.TemporaryDirectory() as tmp:
                copy = Path(tmp) / 'source'
                shutil.copytree(app.SOURCE, copy)
                (copy / ('chart/values.yaml' if change == 'edit' else 'chart/templates/extra.yaml')).write_text('kind: ClusterRole\n')
                with self.assertRaisesRegex(app.Refused, 'differs'):
                    app.pin(copy)

    def test_only_a_digest_can_replace_the_pinned_image(self):
        manifest = app.pin()
        self.assertEqual(app.image_digest(manifest, ''), manifest['image']['digest'])
        other = 'sha256:' + 'a' * 64
        self.assertEqual(app.image_digest(manifest, other), other)
        for bad in ('latest', 'dev', 'sha256:abc', other + ';rm -rf /', 'docker.io/x/y@' + other):
            with self.subTest(bad), self.assertRaises(app.Refused):
                app.image_digest(manifest, bad)

    def test_no_environment_or_account_value_is_written_into_the_tool(self):
        source = Path(app.__file__).read_text()
        import kit_environments
        config = kit_environments.load()
        private_values = (config['dns']['dns_suffix'], config['aws']['account_id'],
                          config['aws'].get('profile'), config['shared_base']['id'])
        for private in private_values:
            if private:
                self.assertNotIn(private, source)


class Rendering(unittest.TestCase):
    @unittest.skipUnless(HELM, 'the locked Helm binary is not present in this checkout')
    def test_the_real_chart_renders_with_the_pinned_image_and_the_environment_host(self):
        manifest = app.pin()
        with tempfile.TemporaryDirectory() as work:
            text, values_file = app.render(HELM, app.values(DOMAIN, ENVIRONMENT, manifest['image']['digest'], manifest), manifest, work)
            self.assertEqual(json.loads(values_file.read_text())['image']['digest'], manifest['image']['digest'])
        self.assertIn('ghcr.io/mosip-asia/dpi-register-id@' + manifest['image']['digest'], text)
        self.assertIn('https://register.e1.example.org/api/login/callback', text)
        self.assertIn('value: "false"', text.split('IDREPO_INPROCESS_FALLBACK', 1)[1][:80])
        for key in app.SECRET_KEYS:
            self.assertIn('key: ' + key, text)

    def test_a_rendering_with_anything_unexpected_is_refused(self):
        manifest = app.pin()
        chart_values = app.values(DOMAIN, ENVIRONMENT, manifest['image']['digest'], manifest)
        image = 'ghcr.io/mosip-asia/dpi-register-id@' + manifest['image']['digest']
        good = ('kind: Deployment\n  image: "%s"\n  runAsNonRoot: true\n  readOnlyRootFilesystem: true\n  allowPrivilegeEscalation: false\n  %s: %s\n---\nkind: Service\n'
                % (image, app.LABEL_OWNER, app.APP))
        app.verify_rendered(good, chart_values)
        for bad in (good + '---\nkind: ClusterRole\n', good.replace(image, 'ghcr.io/mosip-asia/dpi-register-id:latest'), good + '  namespace: kube-system\n',
                    good + '  hostNetwork: true\n', good.replace('runAsNonRoot: true', ''), good + '  - image: "busybox"\n', good + '    "helm.sh/hook": pre-install\n'):
            with self.subTest(bad[-40:]), self.assertRaises(app.Refused):
                app.verify_rendered(bad, chart_values)


class Operations(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.tools, self.admin, self.manifest = Tools(), Admin(), app.pin()

    def cluster(self):
        return app.Cluster('helm', 'kubectl', self.work / 'admin.kubeconfig', self.work, run=self.tools)

    def keycloak(self):
        return app.Keycloak('https://iam.e1.example.org/auth', 'admin', 'pw', opener=self.admin)

    def deploy(self, status=200, cluster=None):
        return app.deploy(cluster or self.cluster(), self.keycloak(), ENVIRONMENT, DOMAIN, self.work / 'values.json', self.manifest, opener=site(status), sleep=lambda s: None)

    def applied(self):
        return [(config, json.loads(row)) for binary, config, rest, text in self.tools.calls if rest[0] == 'apply' for row in [json.dumps(item) for item in json.loads(text)['items']]]

    def test_a_first_deploy_makes_only_its_own_objects_as_a_helm_release(self):
        result = self.deploy()
        self.assertTrue(app.accepted(result))
        self.assertEqual([row['revision'] for row in result['revisions']], [1])
        labels = self.tools.namespace['metadata']['labels']
        self.assertEqual((labels[app.LABEL_ENVIRONMENT], labels[app.LABEL_OWNER], labels['istio-injection']), (ENVIRONMENT, app.APP, 'enabled'))
        self.assertEqual({o['metadata'].get('namespace', o['metadata']['name']) for _, o in self.applied()}, {app.NAMESPACE})
        upgrade = next(rest for binary, _, rest, _ in self.tools.calls if binary == 'helm' and rest[0] == 'upgrade')
        self.assertEqual((upgrade[1], upgrade[2]), ('--install', app.APP))
        self.assertIn(str(self.work / 'values.json'), upgrade)

    def test_everything_but_the_namespace_and_its_role_uses_the_namespace_only_token(self):
        self.deploy()
        for config, item in self.applied():
            admin_kinds = {'Namespace', 'ServiceAccount', 'Role', 'RoleBinding'}
            self.assertEqual(config, 'admin.kubeconfig' if item['kind'] in admin_kinds else 'deployer.kubeconfig', item['kind'])
        self.assertEqual({config for binary, config, _, _ in self.tools.calls if binary == 'helm'}, {'deployer.kubeconfig'})
        self.assertEqual((self.work / 'deployer.kubeconfig').stat().st_mode & 0o777, 0o600)
        rules = next(o for _, o in self.applied() if o['kind'] == 'Role')['rules']
        resources = {r for rule in rules for r in rule['resources']}
        self.assertFalse(resources & {'namespaces', 'nodes', 'clusterroles', 'persistentvolumes', 'roles', 'rolebindings', '*'})
        self.assertNotIn('*', {verb for rule in rules for verb in rule['verbs']})
        self.assertFalse(any(o['kind'].startswith('Cluster') for _, o in self.applied()))

    def test_the_route_is_the_applications_own_gateway_on_the_internal_ingress(self):
        self.deploy()
        objects = {o['kind']: o for _, o in self.applied()}
        self.assertEqual(objects['Gateway']['spec']['selector'], {'istio': 'ingressgateway-internal'})
        self.assertEqual(objects['Gateway']['spec']['servers'][0]['hosts'], ['register.e1.example.org'])
        self.assertEqual((objects['VirtualService']['spec']['hosts'], objects['VirtualService']['spec']['gateways']), (['register.e1.example.org'], [app.APP]))
        self.assertEqual(objects['Gateway']['metadata']['namespace'], app.NAMESPACE)

    def test_three_dedicated_clients_with_only_their_roles_and_no_existing_client_changed(self):
        self.deploy()
        login, admin, idrepo = (self.admin.clients[realm][name] for realm, name in (('register-id', 'register-id'), ('register-id', 'register-id-admin'),
                                                                                        ('mosip', 'register-id-idrepo')))
        self.assertFalse(login['directAccessGrantsEnabled'])
        self.assertEqual(login['redirectUris'], ['https://register.e1.example.org/api/login/callback', 'https://register.e1.example.org/api/desk/login/callback'])
        self.assertEqual(sorted(self.admin.client_roles), [('register-id', 'user-of-c-register-id-admin', 'manage-users'),
                                                            ('register-id', 'user-of-c-register-id-admin', 'view-users')])
        self.assertEqual(sorted(self.admin.realm_roles), [('user-of-c-register-id-idrepo', 'ID_REPOSITORY'), ('user-of-c-register-id-idrepo', 'REGISTRATION_PROCESSOR')])
        self.assertEqual(sorted((r, m['name']) for r, _, m in self.admin.mappers), [('mosip', 'mosip-audience'), ('register-id', 'uin')])
        self.assertEqual(next(m for _, _, m in self.admin.mappers if m['name'] == 'mosip-audience')['config']['included.client.audience'], 'mosip-regproc-client')
        changed = [path for method, path in self.admin.calls if method != 'GET' and 'mosip-regproc-client' in path]
        self.assertEqual(changed, [])
        data = {k: base64.b64decode(v).decode() for k, v in self.tools.secret.items()}
        self.assertEqual(set(data), set(app.SECRET_KEYS))
        self.assertEqual(data['IDREPO_CLIENT_SECRET'], idrepo['secret'])
        self.assertEqual(data['KEYCLOAK_ADMIN_CLIENT_SECRET'], admin['secret'])
        self.assertTrue(data['FACE_LOGIN_REDEEM_SECRET'])
        self.assertNotIn('pw', data.values())
        command_lines = ' '.join(' '.join(rest) for _, _, rest, _ in self.tools.calls)
        self.assertFalse(any(value and value in command_lines for value in data.values()))

    def test_people_log_in_to_a_realm_of_its_own_and_the_mosip_realm_gets_only_the_identity_client(self):
        self.deploy()
        realm = self.admin.realms['register-id']
        self.assertEqual((realm['enabled'], realm['loginWithEmailAllowed'], realm['attributes'][app.LABEL_OWNER]), (True, True, ENVIRONMENT))
        self.assertEqual(realm['attributes']['frontendUrl'], 'https://iam.e1.example.org/auth')   # as the deployment sets on the mosip realm
        self.assertEqual(self.admin.roles['register-id'], {'officer', 'admin'})
        self.assertEqual(set(self.admin.clients['register-id']), {'realm-management', 'register-id', 'register-id-admin'})
        self.assertEqual(set(self.admin.clients['mosip']), {'mosip-regproc-client', 'realm-management', 'register-id-idrepo'})
        mosip_writes = {path for method, path in self.admin.calls if method != 'GET' and path.startswith('/admin/realms/mosip/')}
        self.assertTrue(all('c-register-id-idrepo' in path or path == '/admin/realms/mosip/clients' for path in mosip_writes), mosip_writes)
        self.assertFalse(any(method != 'GET' and (path.startswith('/admin/realms/mosip/roles') or 'authentication' in path) for method, path in self.admin.calls))
        values = app.values(DOMAIN, ENVIRONMENT, self.manifest['image']['digest'], self.manifest)['keycloak']
        self.assertEqual((values['realm'], values['idrepoRealm']), ('register-id', 'mosip'))

    def test_a_realm_made_before_the_frontend_url_gets_it_and_keeps_its_mark(self):
        self.admin.realms['register-id'] = {'realm': 'register-id', 'attributes': {app.LABEL_OWNER: ENVIRONMENT, 'other': 'kept'}}
        self.admin.clients['register-id'] = {'realm-management': {'id': 'c-realm-management', 'clientId': 'realm-management'}}
        self.admin.roles['register-id'] = set()
        self.deploy()
        self.assertEqual(self.admin.realms['register-id']['attributes'],
                         {app.LABEL_OWNER: ENVIRONMENT, 'other': 'kept', 'frontendUrl': 'https://iam.e1.example.org/auth'})
        puts = [path for method, path in self.admin.calls if method == 'PUT' and path == '/admin/realms/register-id']
        self.deploy()                                                # a second deploy finds it right and changes nothing
        self.assertEqual(len([path for method, path in self.admin.calls if method == 'PUT' and path == '/admin/realms/register-id']), len(puts))

    def test_a_realm_of_the_same_name_that_is_not_ours_is_refused_before_any_change(self):
        self.admin.realms['register-id'] = {'realm': 'register-id', 'attributes': {}}
        self.admin.clients['register-id'], self.admin.roles['register-id'] = {}, set()
        with self.assertRaisesRegex(app.Refused, 'realm_exists_and_is_not_ours'):
            self.deploy()
        self.assertEqual([c for c in self.admin.calls if c[0] != 'GET' and not c[1].endswith('/token')], [])

    def test_an_upgrade_keeps_the_secrets_and_a_rollback_returns_to_the_previous_good_revision(self):
        self.deploy()
        before, mappers = dict(self.tools.secret), len(self.admin.mappers)
        self.deploy()
        self.assertEqual((self.tools.secret, len(self.admin.mappers)), (before, mappers))
        self.assertEqual([row['revision'] for row in self.tools.releases], [1, 2])
        result = app.rollback(self.cluster(), ENVIRONMENT, DOMAIN, opener=site(), sleep=lambda s: None)
        self.assertEqual((result['rolled_back_to'], [row['revision'] for row in result['revisions']]), (1, [1, 2, 3]))

    def test_there_is_nothing_to_roll_back_to_after_one_revision_or_without_an_installation(self):
        with self.assertRaisesRegex(app.Refused, 'not_installed'):
            app.rollback(self.cluster(), ENVIRONMENT, DOMAIN)
        self.deploy()
        with self.assertRaisesRegex(app.Refused, 'no_earlier_successful_revision'):
            app.rollback(self.cluster(), ENVIRONMENT, DOMAIN)

    def test_nothing_changes_when_the_deployment_lacks_a_needed_service_or_an_object_is_not_ours(self):
        self.tools.missing = {app.NEEDED['ID Repository service']}
        with self.assertRaisesRegex(app.Refused, 'ID Repository service'):
            self.deploy()
        self.tools.missing, self.tools.namespace = set(), {'metadata': {'name': app.NAMESPACE, 'labels': {}}}
        with self.assertRaisesRegex(app.Refused, 'namespace_exists_and_is_not_ours'):
            self.deploy()
        self.tools.namespace = None
        self.admin.realms['register-id'] = {'realm': 'register-id', 'attributes': {app.LABEL_OWNER: ENVIRONMENT}}
        self.admin.clients['register-id'], self.admin.roles['register-id'] = {}, set()
        for name in app.CLIENTS:
            realm = 'mosip' if name == app.IDREPO_CLIENT else 'register-id'
            with self.subTest(name):
                self.admin.clients[realm][name] = {'id': 'x', 'clientId': name, 'attributes': {app.LABEL_OWNER: 'another-environment'}}
                with self.assertRaisesRegex(app.Refused, 'client_exists_and_is_not_ours'):
                    self.deploy()
                with self.assertRaisesRegex(app.Refused, 'client_exists_and_is_not_ours'):
                    app.remove(self.cluster(), self.keycloak(), ENVIRONMENT)
                del self.admin.clients[realm][name]
        self.assertEqual([c for c in self.tools.calls if c[2][0] in ('apply', 'delete', 'upgrade', 'uninstall')], [])
        self.assertEqual([c for c in self.admin.calls if c[0] != 'GET' and not c[1].endswith('/token')], [])

    def test_an_unhealthy_application_is_reported_and_not_accepted(self):
        result = self.deploy(status=503)
        self.assertFalse(app.accepted(result))
        self.assertEqual(result['probes']['/ready']['http'], 503)

    def test_remove_uninstalls_deletes_only_what_it_made_and_can_be_repeated(self):
        self.deploy()
        result = app.remove(self.cluster(), self.keycloak(), ENVIRONMENT)
        self.assertEqual((result['namespace_removed'], result['keycloak_clients_removed'], result['namespace_present_after']), (True, 3, False))
        self.assertEqual(set(self.admin.clients['mosip']), {'mosip-regproc-client', 'realm-management'})
        self.assertEqual(set(self.admin.clients['register-id']), {'realm-management'})
        self.assertIn('register-id', self.admin.realms)         # the realm and its people stay
        self.assertTrue(any(rest[0] == 'uninstall' for binary, _, rest, _ in self.tools.calls if binary == 'helm'))
        self.assertEqual([rest[2] for _, _, rest, _ in self.tools.calls if rest[:2] == ('delete', 'namespace')], [app.NAMESPACE])
        again = app.remove(self.cluster(), self.keycloak(), ENVIRONMENT)
        self.assertEqual((again['namespace_removed'], again['keycloak_clients_removed']), (False, 0))

    def test_a_failed_upgrade_keeps_masked_diagnostics_with_the_error(self):
        self.tools.fail = {'upgrade'}
        cluster = self.cluster()
        with self.assertRaisesRegex(app.Refused, 'helm_upgrade_failed'):
            self.deploy(cluster=cluster)
        files = app.collect(cluster, cluster.live + ('SEEN-value',))
        everything = b''.join(files.values())
        self.assertIn(b'Error: failed', files['failed-command.txt'])
        self.assertNotIn(TEST_PASSWORD, everything)
        self.assertNotIn(b'SEEN-value', everything)
        self.assertEqual(set(files), set(app.DIAGNOSTICS) | {'failed-command.txt'})
        for value in cluster.live:
            self.assertNotIn(value.encode(), everything)


class Gate(unittest.TestCase):
    def held(self, mosip, owner_error=None, hosts=(('verified',),)):
        state = {'deployment_generation': 'gen-1', 'revision': 'a' * 40, 'stages': {'mosip': [list(row) for row in mosip], 'hosts': list(hosts)}}
        asked = []

        class State:
            def __init__(self, *a, **k):
                pass

            def read(self):
                return state, None, None

        class Owner:
            def __init__(self, *a, **k):
                pass

            def require_owner(self, **identity):
                asked.append(identity)
                if owner_error:
                    raise owner_error
        store = types.SimpleNamespace(client=None, bucket='b', account_id='1', kms_key_arn='k', storage_protection_verifier=None)
        with patch.dict(sys.modules, {'chain_state_store': types.SimpleNamespace(ChainStateStore=State), 'chain_ownership': types.SimpleNamespace(ChainOwnership=Owner)}):
            return app.held_environment(store, ENVIRONMENT, 'chain-123456'), asked

    def test_only_the_owning_chain_with_a_verified_mosip_stage_passes(self):
        state, asked = self.held([('applied', 'verified')])
        self.assertEqual(asked, [{'chain_id': 'chain-123456', 'deployment_generation': 'gen-1', 'revision': 'a' * 40, 'authorization_id': 'chain-123456'}])
        for history in ([], [('planned', 'applied')], [('verified',), ('planned',)]):
            with self.subTest(history), self.assertRaisesRegex(app.Refused, 'mosip_stage_is_not_verified'):
                self.held(history)
        with self.assertRaisesRegex(ValueError, 'held by another'):
            self.held([('verified',)], owner_error=ValueError('held by another'))

    def test_no_change_is_allowed_once_a_teardown_has_started(self):
        state = {'deployment_generation': 'gen-1', 'revision': 'a' * 40, 'stages': {'mosip': [['verified']], 'hosts': [['verified']],
                                                                                  'teardown': [['planned', 'authorized', 'applying', 'failed']]}}

        class State:
            def __init__(self, *a, **k):
                pass

            def read(self):
                return state, None, None
        owner = types.SimpleNamespace(ChainOwnership=lambda *a, **k: types.SimpleNamespace(require_owner=lambda **i: None))
        store = types.SimpleNamespace(client=None, bucket='b', account_id='1', kms_key_arn='k', storage_protection_verifier=None)
        with patch.dict(sys.modules, {'chain_state_store': types.SimpleNamespace(ChainStateStore=State), 'chain_ownership': owner}):
            app.held_environment(store, ENVIRONMENT, 'chain-123456')
            with self.assertRaisesRegex(app.Refused, 'teardown_has_started'):
                app.held_environment(store, ENVIRONMENT, 'chain-123456', changing=True)

    def test_each_run_writes_one_new_evidence_attempt_with_the_summary_first(self):
        kept = {}

        class Client:
            def head_object(self, Key, **k):
                if Key not in kept:
                    raise KeyError(Key)
                return {}

        def retain(environment, chain_id, stage, action, number, work, names, *, store):
            prefix = 'p/%d/' % number
            for name in names:
                key = prefix + name
                if key in kept:
                    raise RuntimeError('exists')
                kept[key] = True
        store = types.SimpleNamespace(client=Client(), bucket='b', account_id='1')
        interface = types.SimpleNamespace(evidence_prefix=lambda e, c, s, a, n: 'p/%d/' % n)
        with tempfile.TemporaryDirectory() as tmp, patch.dict(sys.modules, {'chain_stage_output': types.SimpleNamespace(retain=retain), 'chain_stage_interface': interface}):
            self.assertEqual(app.retain(store, ENVIRONMENT, 'chain-123456', Path(tmp), {'summary.json': b'1'}), 1)
            self.assertEqual(app.retain(store, ENVIRONMENT, 'chain-123456', Path(tmp), {'describe.txt': b'd', 'summary.json': b'2'}), 2)
        self.assertEqual(sorted(kept), ['p/1/summary.json', 'p/2/describe.txt', 'p/2/summary.json'])

    def test_a_partial_write_of_this_run_is_reported_at_once_and_a_lost_race_moves_on(self):
        for lost_race in (False, True):
            kept, puts = {}, []

            class Client:
                def head_object(self, Key, **k):
                    if Key not in kept:
                        raise KeyError(Key)

                def get_object(self, Key, **k):
                    return {'Body': io.BytesIO(kept[Key])}

            def retain(environment, chain_id, stage, action, number, work, names, *, store):
                puts.append(number)
                if lost_race and number == 1:
                    kept['p/1/summary.json'] = b'someone else'
                    raise RuntimeError('exists')
                kept['p/%d/summary.json' % number] = (Path(work) / 'summary.json').read_bytes()
                if not lost_race:
                    raise RuntimeError('upload of the second file failed')
            store = types.SimpleNamespace(client=Client(), bucket='b', account_id='1')
            interface = types.SimpleNamespace(evidence_prefix=lambda e, c, s, a, n: 'p/%d/' % n)
            with self.subTest(lost_race=lost_race), tempfile.TemporaryDirectory() as tmp, \
                    patch.dict(sys.modules, {'chain_stage_output': types.SimpleNamespace(retain=retain), 'chain_stage_interface': interface}):
                if lost_race:
                    self.assertEqual(app.retain(store, ENVIRONMENT, 'chain-123456', Path(tmp), {'summary.json': b'mine'}), 2)
                else:
                    with self.assertRaisesRegex(RuntimeError, 'second file'):
                        app.retain(store, ENVIRONMENT, 'chain-123456', Path(tmp), {'summary.json': b'mine', 'describe.txt': b'd'})
                    self.assertEqual(puts, [1])

    def test_collecting_diagnostics_does_not_overwrite_the_failed_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            tools = Tools()
            tools.fail = {'get'}
            cluster = app.Cluster('helm', 'kubectl', Path(tmp) / 'admin.kubeconfig', tmp, run=tools)
            (Path(tmp) / 'failed-command.txt').write_bytes(b'Error: the helm failure')
            self.assertIn(b'the helm failure', app.collect(cluster)['failed-command.txt'])

    def test_manifests_are_one_json_list(self):
        objects = [{'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'name': name}} for name in ('a', 'b')]
        self.assertEqual(json.loads(app.documents(objects)), {'apiVersion': 'v1', 'kind': 'List', 'items': objects})

    def test_an_expired_administrator_token_is_renewed_once(self):
        admin, seen = Admin(), []

        def opener(request, timeout=None):
            if request.full_url.endswith('clientId=x') and not seen:
                seen.append(1)
                raise urllib.error.HTTPError(request.full_url, 401, 'expired', {}, io.BytesIO())
            return admin(request, timeout)
        keycloak = app.Keycloak('https://iam.e1.example.org/auth', 'admin', 'pw', opener=opener)
        self.assertIsNone(keycloak.client('x'))
        self.assertEqual(len([c for c in admin.calls if c[1].endswith('/token')]), 2)

    def test_evidence_has_its_own_stage(self):
        import chain_stage_interface
        self.assertEqual(chain_stage_interface.evidence_prefix('e1', 'chain-123456', 'app', 'repair', 1), 'environments/e1/chains/chain-123456/app/repair/1/')



if __name__ == '__main__':
    unittest.main()

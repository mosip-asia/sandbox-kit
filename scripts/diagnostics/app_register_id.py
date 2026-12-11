#!/usr/bin/env python3
"""Deploy, update, roll back and inspect register-id on a retained environment without rebuilding its infrastructure.

  app_register_id.py --operation check|deploy|face-login|status|diagnose|rollback|remove --environment ID --chain-id chain-N --helm PATH --kubectl PATH --work DIR
                     [--image-digest sha256:...]

The public application-update workflow exposes check, deploy, face-login, status and rollback. It accepts a digest from the pinned image repository.

What it changes, and nothing else:
  * one namespace, `register-id`, on the Main cluster: a Helm release of the vendored, digest-pinned upstream chart; a Redis for it; its Secrets; its own Istio
    Gateway and VirtualService for `register.<environment domain>` on the existing internal ingress gateway (the support host already sends a name it does not
    list there, and the wildcard DNS record, certificate and VPN destinations cover it);
  * a realm of its own, `register-id`, that it creates and marks as its own, with the realm roles `officer` and `admin`; in it, a public PKCE login client with a
    `uin` claim and a service client with only that realm's `manage-users` and `view-users`. People log in to register-id in this realm, so the `mosip` realm's
    login flow is never changed;
  * one client in the `mosip` realm that it creates and marks as its own: an identity client granted the `ID_REPOSITORY` and `REGISTRATION_PROCESSOR` roles.
    No existing client, role or secret is changed.

Permissions: the namespace and a namespace-only Role are created with the deployment's cluster administrator handoff; the Secrets, the Redis, the route and the
Helm release are made with a one-hour token of that Role, so a chart cannot create anything outside the namespace. The Keycloak administrator password stays on
the runner and never reaches the cluster.

It refuses unless the chain named is the one that holds the environment and its MOSIP stage is verified, and never adopts a namespace or client it did not mark.
It uses no Terraform and keeps no state outside the cluster, so destroying the environment removes everything it made; only its protected evidence remains. No
secret is printed: command output is retained, masked, in the chain's protected evidence, and the run prints names, states and digests only.

Limits. The namespace-only Role limits which API OBJECTS the chart can create, not what they can do: the namespace has no Pod Security restriction (the mesh's
init container needs network rights), so a workload or route created there could affect the node or other hosts' traffic. What protects the deployment is the
digest-pinned chart and the check that it renders exactly one unprivileged Deployment and one Service. The admin client's `manage-users` role can change any user
of the realm, and the identity client also holds the realm's default roles. Redis keeps drafts, sessions, the audit log, locks and the staff list in memory only:
a pod restart, or a pause and resume, loses them.

Do not dispatch this while a lifecycle operation (destroy, pause, resume, verify) is queued or running."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets as random_source
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

KIT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]

import credential_redaction
import diag_safety

APP, NAMESPACE, REDIS, SECRET, REALM = 'register-id', 'register-id', 'register-id-redis', 'register-id', 'mosip'
APP_REALM = 'register-id'                     # people log in here; MOSIP's services keep using REALM
APP_ROLES = ('officer', 'admin')              # the app gives these to staff
SOURCE = KIT / 'scripts/diagnostics/register-id'
LABEL_ENVIRONMENT, LABEL_OWNER = 'sandbox-kit.mosip.io/environment', 'sandbox-kit.mosip.io/app'
LOGIN_CLIENT, ADMIN_CLIENT, IDREPO_CLIENT = 'register-id', 'register-id-admin', 'register-id-idrepo'
CLIENTS = (LOGIN_CLIENT, ADMIN_CLIENT, IDREPO_CLIENT)
APP_CLIENTS = (LOGIN_CLIENT, ADMIN_CLIENT)          # in APP_REALM; IDREPO_CLIENT stays in REALM
ADMIN_ROLES = ('manage-users', 'view-users')
IDREPO_ROLES = ('ID_REPOSITORY', 'REGISTRATION_PROCESSOR')
IDREPO_AUDIENCE = 'mosip-regproc-client'      # an audience MOSIP's services already accept; the identity client's token names it, and is granted the two roles above
DEPLOYER = 'register-id-deployer'
OPERATIONS = ('check', 'deploy', 'face-login', 'status', 'diagnose', 'rollback', 'remove')
CHANGES = ('deploy', 'face-login', 'rollback', 'remove')     # these hold the environment guard and are refused once a teardown has started
# Face login (steps 3 and 4 of dpi-register-id docs/kit-keycloak-setup.md at the pinned revision): the plug-in jar of the same release, copied into the running
# Keycloak pod (hot-deployed, no restart; gone after a Keycloak restart, so run face-login again then), and the browser flow of APP_REALM. MOSIP's realm is untouched.
FACE_JAR = {'path': '/releases/download/v0.1.0/register-id-face-login.jar',            # under the pinned source repository
            'sha256': '62094853d063f7d6303a50cb681ebac40f6a21358731d230972e983216afbe55'}
FACE_PROVIDER, FACE_JAR_PATH = 'register-id-face-login', '/opt/bitnami/keycloak/standalone/deployments/register-id-face-login.jar'
FACE_FLOW, FACE_CHOICE, FACE_CONFIG = 'register id face', 'register id face or password', 'register-id face login'
USERNAME_FORM, PASSWORD_FORM = 'auth-username-form', 'auth-password-form'
DIGEST = re.compile(r'sha256:[0-9a-f]{64}\Z')
CHAIN = re.compile(r'chain-[0-9]{6,20}\Z')
# Both profiles may run the application; the orchestrator installs it by itself on RDI, and on Hackathon when public access is selected.
PROFILES = ('rdi-reference', 'hackathon')
SECRET_KEYS = ('REDIS_URL', 'APPLICATION_STORE_KEY', 'DJANGO_SECRET_KEY', 'IDREPO_CLIENT_SECRET', 'KEYCLOAK_ADMIN_CLIENT_SECRET', 'KEYCLOAK_OIDC_CLIENT_SECRET',
               'REGISTER_ID_OPERATOR_TOKEN', 'EMAIL_PASSWORD', 'SMTP_PASSWORD', 'FACE_LOGIN_REDEEM_SECRET')
# What the application needs from the deployment: each is read with the administrator handoff and never changed.
NEEDED = {'ID Repository service': ('service', 'identity', '-n', 'idrepo'), 'UIN generator service': ('service', 'idgenerator', '-n', 'kernel'),
          'Keycloak service': ('service', 'keycloak', '-n', 'keycloak'), 'internal ingress gateway': ('service', 'istio-ingressgateway-internal', '-n', 'istio-system')}
DIAGNOSTICS = {
    'describe.txt': ('describe', 'pods', '-n', NAMESPACE),
    'application.log': ('logs', '-n', NAMESPACE, 'deployment/' + APP, '-c', 'register-id', '--tail=500'),
    'previous.log': ('logs', '-n', NAMESPACE, 'deployment/' + APP, '-c', 'register-id', '--previous', '--tail=200'),
    'redis.log': ('logs', '-n', NAMESPACE, 'deployment/' + REDIS, '-c', 'redis', '--tail=200'),
    'events.txt': ('get', 'events', '-n', NAMESPACE, '--sort-by=.lastTimestamp'),
    'workloads.json': ('get', 'deployments,pods,services,gateways.networking.istio.io,virtualservices.networking.istio.io', '-n', NAMESPACE, '-o', 'json'),
}


class Refused(Exception):
    """Carries a fixed reason label, safe to print."""


# --- pinned inputs and rendering ----------------------------------------------------------------------------------------------------
def pin(source=SOURCE):
    """The source manifest, after proving that every vendored file is exactly the recorded one and nothing was added."""
    manifest = json.loads((source / 'source-manifest.json').read_text())
    present = {str(path.relative_to(source)) for path in source.rglob('*') if path.is_file() and path.name != 'source-manifest.json'}
    if present != set(manifest['files']) or any(hashlib.sha256((source / name).read_bytes()).hexdigest() != digest for name, digest in manifest['files'].items()):
        raise Refused('vendored_chart_differs_from_its_manifest')
    return manifest


def image_digest(manifest, requested):
    """The application image: the pinned digest, or one a person names for this iteration. Only a digest, only of the pinned repository."""
    digest = requested or manifest['image']['digest']
    if not DIGEST.fullmatch(digest):
        raise Refused('image_digest_must_be_sha256_and_64_hex')
    return digest


def values(domain, environment, digest, manifest):
    """The chart's values for this environment. The chart has no defaults for application settings, so every one is stated here."""
    host = 'register.' + domain
    registry, repository = manifest['image']['repository'].split('/', 1)
    return {
        'image': {'registry': registry, 'repository': repository, 'digest': digest},
        'fullnameOverride': APP, 'publicHost': {'hostname': 'register', 'domain': domain},
        'commonLabels': {'app.kubernetes.io/component': 'mosip', LABEL_ENVIRONMENT: environment, LABEL_OWNER: APP},
        'projectName': APP, 'environment': 'prod', 'buildVersion': digest[7:19], 'logLevel': 'INFO', 'debug': 'false', 'allowedHosts': host, 'fastapiWorkers': '1',
        'cookieSecure': 'true', 'operatorRole': 'reader',
        'mosip': {'idrepoBaseUrl': 'http://identity.idrepo', 'idgeneratorBaseUrl': 'http://idgenerator.kernel', 'inprocessFallback': 'false',
                  'enrollSuccessLimit': '100', 'httpTimeout': '30', 'httpRetries': '2', 'httpBackoffSeconds': '0.5'},
        'keycloak': {'url': 'https://iam.%s/auth' % domain, 'internalUrl': 'http://keycloak.keycloak/auth', 'realm': APP_REALM, 'idrepoRealm': REALM, 'idrepoClientId': IDREPO_CLIENT,
                     'adminClientId': ADMIN_CLIENT, 'oidcClientId': LOGIN_CLIENT, 'redirectUri': 'https://%s/api/login/callback' % host},
        'email': {'provider': 'off', 'from': 'off'}, 'smtp': {'host': 'off', 'port': '587', 'user': 'off', 'starttls': 'true'},
        'existingSecret': SECRET,
    }


def render(helm, chart_values, manifest, work, *, run=subprocess.run):
    """`helm template` of the vendored chart with exactly the values that will be installed, verified: one Deployment and one Service, the one pinned image, no
    cluster-wide or privileged object. Returns (rendered text, the values file)."""
    path = Path(work) / 'values.json'
    path.write_text(json.dumps(chart_values, indent=1, sort_keys=True) + '\n')
    done = run([str(helm), 'template', APP, str(SOURCE / 'chart'), '--namespace', NAMESPACE, '--kube-version', manifest['kube_version'], '--values', str(path)],
               capture_output=True, timeout=120)
    if done.returncode:
        (Path(work) / 'render-error.txt').write_bytes(done.stderr or b'(no output)')
        raise Refused('chart_render_failed')
    text = done.stdout.decode('utf-8')
    verify_rendered(text, chart_values)
    return text, path


def verify_rendered(text, chart_values):
    image = '%s/%s@%s' % (chart_values['image']['registry'], chart_values['image']['repository'], chart_values['image']['digest'])
    kinds = sorted(re.findall(r'(?m)^kind:[ \t]*(\S+)', text))
    images = re.findall(r'(?m)^[ \t]*(?:- )?image:[ \t]*"?([^"\s]+)"?', text)
    namespaces = set(re.findall(r'(?m)^[ \t]*namespace:[ \t]*"?([^"\s]+)', text))
    if kinds != ['Deployment', 'Service']:
        raise Refused('chart_renders_unexpected_objects')
    if images != [image]:
        raise Refused('chart_renders_an_unpinned_image')
    if namespaces - {NAMESPACE} or re.search(r'(?m)^[ \t]*(hostNetwork|hostPID|hostIPC|hostPath|privileged: true|serviceAccountName|automountServiceAccountToken: true|"?helm\.sh/hook)', text):
        raise Refused('chart_renders_a_privileged_or_foreign_setting')
    for needed in ('runAsNonRoot: true', 'readOnlyRootFilesystem: true', 'allowPrivilegeEscalation: false', LABEL_OWNER + ': ' + APP):
        if needed not in text:
            raise Refused('chart_renders_without_a_required_safeguard')


def labels(environment):
    return {LABEL_ENVIRONMENT: environment, LABEL_OWNER: APP}


def namespace_manifest(environment):
    return {'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': NAMESPACE, 'labels': dict(labels(environment), **{'istio-injection': 'enabled'})}}


def rbac_manifests(environment):
    """The deployer's rights: the namespace's own workload objects, nothing cluster-wide and nothing in another namespace."""
    own = labels(environment)
    rules = [{'apiGroups': [''], 'resources': ['services', 'secrets'], 'verbs': ['get', 'list', 'watch', 'create', 'update', 'patch', 'delete']},
             {'apiGroups': [''], 'resources': ['pods', 'pods/log', 'events'], 'verbs': ['get', 'list', 'watch']},
             {'apiGroups': ['apps'], 'resources': ['deployments'], 'verbs': ['get', 'list', 'watch', 'create', 'update', 'patch', 'delete']},
             {'apiGroups': ['apps'], 'resources': ['replicasets'], 'verbs': ['get', 'list', 'watch']},
             {'apiGroups': ['networking.istio.io'], 'resources': ['gateways', 'virtualservices'], 'verbs': ['get', 'list', 'watch', 'create', 'update', 'patch', 'delete']}]

    def meta():
        return {'name': DEPLOYER, 'namespace': NAMESPACE, 'labels': dict(own)}
    return [{'apiVersion': 'v1', 'kind': 'ServiceAccount', 'metadata': meta(), 'automountServiceAccountToken': False},
            {'apiVersion': 'rbac.authorization.k8s.io/v1', 'kind': 'Role', 'metadata': meta(), 'rules': rules},
            {'apiVersion': 'rbac.authorization.k8s.io/v1', 'kind': 'RoleBinding', 'metadata': meta(),
             'roleRef': {'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'Role', 'name': DEPLOYER},
             'subjects': [{'kind': 'ServiceAccount', 'name': DEPLOYER, 'namespace': NAMESPACE}]}]


def support_manifests(environment, domain, manifest):
    """The Kit's own objects around the chart: an in-memory Redis (drafts, sessions, audit log, locks and staff list) and the route."""
    own = labels(environment)
    redis_labels = dict(own, app=REDIS)
    host = 'register.' + domain
    return [
        {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': REDIS, 'namespace': NAMESPACE, 'labels': redis_labels},
         'spec': {'replicas': 1, 'selector': {'matchLabels': {'app': REDIS}}, 'template': {'metadata': {'labels': redis_labels}, 'spec': {
             'automountServiceAccountToken': False, 'securityContext': {'runAsNonRoot': True, 'runAsUser': 999, 'runAsGroup': 999, 'fsGroup': 999},
             'containers': [{'name': 'redis', 'image': manifest['redis']['image'], 'args': ['--requirepass', '$(REDIS_PASSWORD)', '--save', '', '--appendonly', 'no'],
                             'env': [{'name': 'REDIS_PASSWORD', 'valueFrom': {'secretKeyRef': {'name': REDIS, 'key': 'REDIS_PASSWORD'}}}],
                             'ports': [{'containerPort': 6379}], 'readinessProbe': {'tcpSocket': {'port': 6379}, 'periodSeconds': 5},
                             'securityContext': {'allowPrivilegeEscalation': False, 'readOnlyRootFilesystem': True, 'capabilities': {'drop': ['ALL']}},
                             'resources': {'requests': {'cpu': '50m', 'memory': '64Mi'}, 'limits': {'cpu': '500m', 'memory': '256Mi'}},
                             'volumeMounts': [{'name': 'data', 'mountPath': '/data'}]}],
             'volumes': [{'name': 'data', 'emptyDir': {}}]}}}},
        {'apiVersion': 'v1', 'kind': 'Service', 'metadata': {'name': REDIS, 'namespace': NAMESPACE, 'labels': redis_labels},
         'spec': {'selector': {'app': REDIS}, 'ports': [{'name': 'tcp-redis', 'port': 6379, 'targetPort': 6379}]}},
        # The support host sends a name it does not list to the internal ingress gateway, whose own Gateway object accepts only api-internal: the application
        # brings its own.
        {'apiVersion': 'networking.istio.io/v1alpha3', 'kind': 'Gateway', 'metadata': {'name': APP, 'namespace': NAMESPACE, 'labels': own},
         'spec': {'selector': {'istio': 'ingressgateway-internal'}, 'servers': [{'port': {'number': 80, 'name': 'http', 'protocol': 'HTTP'}, 'hosts': [host]}]}},
        {'apiVersion': 'networking.istio.io/v1alpha3', 'kind': 'VirtualService', 'metadata': {'name': APP, 'namespace': NAMESPACE, 'labels': own},
         'spec': {'hosts': [host], 'gateways': [APP],
                  'http': [{'route': [{'destination': {'host': '%s.%s.svc.cluster.local' % (APP, NAMESPACE), 'port': {'number': 80}}}],
                            'headers': {'request': {'set': {'x-forwarded-proto': 'https'}}}}]}},
    ]


def secret_values(existing):
    """The application's Secret values, generated on the runner and kept across updates (drafts and sessions are encrypted with them)."""
    kept = {key: value for key, value in (existing or {}).items() if value}
    redis_password = kept.get('REDIS_PASSWORD') or random_source.token_urlsafe(32)
    result = {key: '' for key in SECRET_KEYS}
    result['APPLICATION_STORE_KEY'] = kept.get('APPLICATION_STORE_KEY') or base64.urlsafe_b64encode(random_source.token_bytes(32)).decode()
    for key in ('DJANGO_SECRET_KEY', 'IDREPO_CLIENT_SECRET', 'KEYCLOAK_ADMIN_CLIENT_SECRET', 'REGISTER_ID_OPERATOR_TOKEN', 'FACE_LOGIN_REDEEM_SECRET'):
        result[key] = kept.get(key) or random_source.token_urlsafe(48)
    result['REDIS_URL'] = 'redis://:%s@%s:6379/0' % (redis_password, REDIS)
    return result, redis_password


def secret_manifests(environment, application, redis_password):
    def secret(name, data):
        return {'apiVersion': 'v1', 'kind': 'Secret', 'type': 'Opaque', 'metadata': {'name': name, 'namespace': NAMESPACE, 'labels': labels(environment)},
                'data': {key: base64.b64encode(value.encode()).decode() for key, value in data.items()}}
    return [secret(SECRET, application), secret(REDIS, {'REDIS_PASSWORD': redis_password})]


def documents(objects):
    # One JSON `List`: the pinned kubectl reads input that starts with `{` as JSON and refuses objects joined with `---`.
    return json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': list(objects)}, sort_keys=True).encode() + b'\n'


# --- Keycloak -----------------------------------------------------------------------------------------------------------------------
class Keycloak:
    """The few admin calls this needs, in the `mosip` realm. `opener` is urllib's, replaceable in tests."""
    def __init__(self, base, username, password, opener=urllib.request.urlopen):
        self.base, self.open = base.rstrip('/'), opener
        self._sign_in_body = urllib.parse.urlencode({'grant_type': 'password', 'client_id': 'admin-cli', 'username': username, 'password': password}).encode()
        self._sign_in()

    def _sign_in(self):
        status, answer = self._send('POST', '/realms/master/protocol/openid-connect/token', self._sign_in_body, 'application/x-www-form-urlencoded', token=None)
        if status != 200:
            raise Refused('keycloak_admin_sign_in_failed_http_%d' % status)
        self.token = answer['access_token']

    def _send(self, method, path, body=None, content='application/json', token=True):
        headers = {'Content-Type': content} if body is not None else {}
        if token:
            headers['Authorization'] = 'Bearer ' + self.token
        try:
            with self.open(urllib.request.Request(self.base + path, data=body, headers=headers, method=method), timeout=60) as response:
                raw = response.read()
                return response.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as error:
            return error.code, None

    def call(self, method, path, document=None, expected=(200,), realm=REALM):
        """An admin call in one realm. realm='' is the realms collection itself (`/admin/realms`)."""
        body = None if document is None else json.dumps(document).encode()
        where = '/admin/realms' + ('/' + realm if realm else '') + path
        status, answer = self._send(method, where, body)
        if status == 401:                               # the short-lived administrator token expired during a long Helm wait: sign in again, once
            self._sign_in()
            status, answer = self._send(method, where, body)
        if status not in expected:
            raise Refused('keycloak_%s_failed_http_%d' % (method.lower(), status))
        return answer

    def client(self, client_id, realm=REALM):
        rows = self.call('GET', '/clients?clientId=' + urllib.parse.quote(client_id), realm=realm) or []
        return next((row for row in rows if row.get('clientId') == client_id), None)

    def check_owned(self, environment):
        """Refuses, before anything changes, an APP_REALM or a client of this tool's names that another environment or a person made."""
        realm = self.call('GET', '', expected=(200, 404), realm=APP_REALM)
        if realm is not None:
            if (realm.get('attributes') or {}).get(LABEL_OWNER) != environment:
                raise Refused('keycloak_realm_exists_and_is_not_ours')
            for name in APP_CLIENTS:
                self.owned(name, environment, APP_REALM)
        self.owned(IDREPO_CLIENT, environment)
        return realm is not None

    def ensure_realm(self, environment, frontend_url):
        """APP_REALM, created and marked as this tool's on the first deploy; refuses a realm of that name it did not make. Adds the app's realm roles.

        frontendUrl is the public IAM address, as the deployment sets on the mosip realm: Keycloak then writes https://iam.<domain> in its pages and
        tokens whichever address a request came in on."""
        realm = self.call('GET', '', expected=(200, 404), realm=APP_REALM)
        if realm is None:
            self.call('POST', '', {'realm': APP_REALM, 'displayName': 'Register ID', 'enabled': True, 'sslRequired': 'external', 'registrationAllowed': False,
                                   'loginWithEmailAllowed': True, 'duplicateEmailsAllowed': False,
                                   'attributes': {LABEL_OWNER: environment, 'frontendUrl': frontend_url}},
                      expected=(201,), realm='')
        else:
            attributes = realm.get('attributes') or {}
            if attributes.get(LABEL_OWNER) != environment:
                raise Refused('keycloak_realm_exists_and_is_not_ours')
            if attributes.get('frontendUrl') != frontend_url:           # every other attribute, the mark included, is sent back unchanged
                self.call('PUT', '', {'realm': APP_REALM, 'attributes': dict(attributes, frontendUrl=frontend_url)}, expected=(204,), realm=APP_REALM)
        for role in APP_ROLES:
            if self.call('GET', '/roles/' + role, expected=(200, 404), realm=APP_REALM) is None:
                self.call('POST', '/roles', {'name': role}, expected=(201,), realm=APP_REALM)

    def provider_loaded(self, provider):
        status, answer = self._send('GET', '/admin/serverinfo')
        if status == 401:
            self._sign_in()
            status, answer = self._send('GET', '/admin/serverinfo')
        if status != 200:
            raise Refused('keycloak_serverinfo_failed_http_%d' % status)
        return provider in (((answer or {}).get('providers') or {}).get('authenticator') or {}).get('providers', {})

    def face_flow(self, settings):
        """The browser flow of APP_REALM: Username Form, then Face or Password Form, with the face step's settings; then bound. Each part is made only
        when missing, so a second run changes nothing. A flow of this name with any other step is refused untouched."""
        done = {'flow': 'present', 'config': 'unchanged', 'binding': 'unchanged'}
        flows = lambda: self.call('GET', '/authentication/flows/%s/executions' % urllib.parse.quote(FACE_FLOW, safe=''), realm=APP_REALM) or []
        if not any(row.get('alias') == FACE_FLOW for row in self.call('GET', '/authentication/flows', realm=APP_REALM) or []):
            self.call('POST', '/authentication/flows', {'alias': FACE_FLOW, 'description': 'UIN, then face or password', 'providerId': 'basic-flow',
                                                        'topLevel': True, 'builtIn': False}, expected=(201,), realm=APP_REALM)
            done['flow'] = 'created'
        rows = flows()
        top = [row for row in rows if row.get('level') == 0]
        inner = [row for row in rows if row.get('level') == 1]
        known = ({'providerId': USERNAME_FORM}, {'displayName': FACE_CHOICE, 'authenticationFlow': True})
        if (any(not any(all(row.get(k) == v for k, v in want.items()) for want in known) for row in top) or
                any(row.get('providerId') not in (FACE_PROVIDER, PASSWORD_FORM) for row in inner) or len(rows) != len(top) + len(inner)):
            raise Refused('keycloak_face_flow_has_other_steps')
        add = lambda flow, provider: self.call('POST', '/authentication/flows/%s/executions/execution' % urllib.parse.quote(flow, safe=''),
                                               {'provider': provider}, expected=(201,), realm=APP_REALM)
        if not any(row.get('providerId') == USERNAME_FORM for row in top):
            add(FACE_FLOW, USERNAME_FORM)
        if not any(row.get('displayName') == FACE_CHOICE for row in top):
            self.call('POST', '/authentication/flows/%s/executions/flow' % urllib.parse.quote(FACE_FLOW, safe=''),
                      {'alias': FACE_CHOICE, 'type': 'basic-flow', 'provider': 'registration-page-form', 'description': ''}, expected=(201,), realm=APP_REALM)
        for provider in (FACE_PROVIDER, PASSWORD_FORM):
            if not any(row.get('providerId') == provider for row in inner):
                add(FACE_CHOICE, provider)
        wanted = {USERNAME_FORM: 'REQUIRED', FACE_CHOICE: 'REQUIRED', FACE_PROVIDER: 'ALTERNATIVE', PASSWORD_FORM: 'ALTERNATIVE'}
        rows = flows()
        for row in rows:
            key = FACE_CHOICE if row.get('authenticationFlow') else row.get('providerId')
            if row.get('requirement') != wanted[key]:
                self.call('PUT', '/authentication/flows/%s/executions' % urllib.parse.quote(FACE_FLOW, safe=''), dict(row, requirement=wanted[key]),
                          expected=(202, 204), realm=APP_REALM)
        face = next(row for row in rows if row.get('providerId') == FACE_PROVIDER)
        if not face.get('authenticationConfig'):
            self.call('POST', '/authentication/executions/%s/config' % face['id'], {'alias': FACE_CONFIG, 'config': settings}, expected=(201,), realm=APP_REALM)
            done['config'] = 'created'
        else:
            row = self.call('GET', '/authentication/config/' + face['authenticationConfig'], realm=APP_REALM)
            if (row or {}).get('config') != settings:
                self.call('PUT', '/authentication/config/' + face['authenticationConfig'], dict(row, config=settings), expected=(204,), realm=APP_REALM)
                done['config'] = 'updated'
        rows = flows()
        if sorted((row.get('level'), FACE_CHOICE if row.get('authenticationFlow') else row.get('providerId'), row.get('requirement')) for row in rows) != sorted(
                [(0, USERNAME_FORM, 'REQUIRED'), (0, FACE_CHOICE, 'REQUIRED'), (1, FACE_PROVIDER, 'ALTERNATIVE'), (1, PASSWORD_FORM, 'ALTERNATIVE')]):
            raise Refused('keycloak_face_flow_not_as_expected')
        if (self.call('GET', '', realm=APP_REALM) or {}).get('browserFlow') != FACE_FLOW:
            self.call('PUT', '', {'realm': APP_REALM, 'browserFlow': FACE_FLOW}, expected=(204,), realm=APP_REALM)
            done['binding'] = 'set'
        if (self.call('GET', '', realm=APP_REALM) or {}).get('browserFlow') != FACE_FLOW:
            raise Refused('keycloak_face_flow_not_bound')
        return done

    def requirements(self):
        """The realm roles and the existing clients the deployment must already have."""
        for role in IDREPO_ROLES:
            self.call('GET', '/roles/' + role)
        if not self.client(IDREPO_AUDIENCE) or not self.client('realm-management'):
            raise Refused('keycloak_client_missing')

    def owned(self, client_id, environment, realm=REALM):
        """The client if it exists and carries this tool's mark for this environment; refuses an unmarked client of the same name."""
        row = self.client(client_id, realm)
        if row and (row.get('attributes') or {}).get(LABEL_OWNER) != environment:
            raise Refused('keycloak_client_exists_and_is_not_ours')
        return row

    def ensure(self, client_id, environment, settings, realm=REALM):
        wanted = dict(settings, clientId=client_id, enabled=True, protocol='openid-connect', attributes=dict(settings.get('attributes', {}), **{LABEL_OWNER: environment}))
        row = self.owned(client_id, environment, realm)
        if row:
            self.call('PUT', '/clients/' + row['id'], dict(row, **wanted), expected=(204,), realm=realm)
        else:
            self.call('POST', '/clients', wanted, expected=(201,), realm=realm)
        return self.client(client_id, realm)['id']

    def ensure_clients(self, environment, domain, admin_secret, identity_secret):
        origin = 'https://register.' + domain
        self.check_owned(environment)                           # refuse before changing any of them
        self.ensure_realm(environment, 'https://iam.%s/auth' % domain)
        login = self.ensure(LOGIN_CLIENT, environment, {'publicClient': True, 'standardFlowEnabled': True, 'directAccessGrantsEnabled': False, 'implicitFlowEnabled': False,
                                                'serviceAccountsEnabled': False, 'redirectUris': [origin + '/api/login/callback', origin + '/api/desk/login/callback'], 'webOrigins': [origin],
                                                'attributes': {'pkce.code.challenge.method': 'S256'}}, APP_REALM)
        uin = {'name': 'uin', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-usermodel-attribute-mapper',
               'config': {'user.attribute': 'uin', 'claim.name': 'uin', 'jsonType.label': 'String', 'id.token.claim': 'true', 'access.token.claim': 'true',
                          'userinfo.token.claim': 'true', 'multivalued': 'false'}}
        if not any(row.get('name') == uin['name'] for row in self.call('GET', '/clients/%s/protocol-mappers/models' % login, realm=APP_REALM) or []):
            self.call('POST', '/clients/%s/protocol-mappers/models' % login, uin, expected=(201,), realm=APP_REALM)
        service = {'publicClient': False, 'standardFlowEnabled': False, 'directAccessGrantsEnabled': False, 'implicitFlowEnabled': False,
                   'serviceAccountsEnabled': True, 'fullScopeAllowed': True}
        administration = self.ensure(ADMIN_CLIENT, environment, dict(service, secret=admin_secret), APP_REALM)
        management = self.client('realm-management', APP_REALM)
        user = self.call('GET', '/clients/%s/service-account-user' % administration, realm=APP_REALM)
        roles = [self.call('GET', '/clients/%s/roles/%s' % (management['id'], role), realm=APP_REALM) for role in ADMIN_ROLES]
        self.call('POST', '/users/%s/role-mappings/clients/%s' % (user['id'], management['id']), roles, expected=(204,), realm=APP_REALM)
        identity = self.ensure(IDREPO_CLIENT, environment, dict(service, secret=identity_secret))
        mapper = {'name': 'mosip-audience', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-audience-mapper',
                  'config': {'included.client.audience': IDREPO_AUDIENCE, 'access.token.claim': 'true', 'id.token.claim': 'false'}}
        if not any(row.get('name') == mapper['name'] for row in self.call('GET', '/clients/%s/protocol-mappers/models' % identity) or []):
            self.call('POST', '/clients/%s/protocol-mappers/models' % identity, mapper, expected=(201,))
        user = self.call('GET', '/clients/%s/service-account-user' % identity)
        self.call('POST', '/users/%s/role-mappings/realm' % user['id'], [self.call('GET', '/roles/' + role) for role in IDREPO_ROLES], expected=(204,))

    def remove_clients(self, environment):
        """Deletes the three clients. The realm APP_REALM stays: deleting it would delete every person's login account. A later deploy reuses it."""
        app_realm = self.check_owned(environment)
        rows = [(self.owned(name, environment, APP_REALM) if app_realm else None, APP_REALM) for name in APP_CLIENTS]
        rows.append((self.owned(IDREPO_CLIENT, environment), REALM))
        for row, realm in rows:
            if row:
                self.call('DELETE', '/clients/' + row['id'], expected=(204,), realm=realm)
        return sum(1 for row, _ in rows if row)


# --- the cluster --------------------------------------------------------------------------------------------------------------------
class Cluster:
    """kubectl and Helm. `admin` is the deployment's cluster-administrator kubeconfig, used only to read, to create the namespace with its Role, to mint the
    deployer's token and to delete the namespace. Secrets, workloads, the route and the Helm release are made with the deployer's kubeconfig."""
    def __init__(self, helm, kubectl, admin, work, *, run=subprocess.run):
        self.helm_binary, self.kubectl_binary, self.admin_config, self.work, self._run = str(helm), str(kubectl), Path(admin), Path(work), run
        self.deployer_config, self.live = None, ()

    def _call(self, argv, data=None):
        done = self._run(argv, input=data, capture_output=True, timeout=420)
        return done.returncode, done.stdout, done.stderr

    def _checked(self, label, argv, data, check):
        code, output, error = self._call(argv, data)
        if check and code:
            (self.work / 'failed-command.txt').write_bytes(error[-20000:] or b'(no output)')
            raise Refused(label + '_failed')
        return code, output, error

    def admin(self, *argv, data=None, check=True):
        return self._checked('kubectl_' + argv[0], [self.kubectl_binary, '--kubeconfig', str(self.admin_config), '--request-timeout=330s', *argv], data, check)

    def _deployer_config(self):
        if self.deployer_config is None:
            raise Refused('deployer_access_not_prepared')
        return str(self.deployer_config)

    def deployer(self, *argv, data=None, check=True):
        return self._checked('kubectl_' + argv[0], [self.kubectl_binary, '--kubeconfig', self._deployer_config(), '--request-timeout=330s', *argv], data, check)

    def helm(self, *argv, check=True):
        return self._checked('helm_' + argv[0], [self.helm_binary, '--kubeconfig', self._deployer_config(), '--namespace', NAMESPACE, *argv], None, check)

    def namespace(self, environment):
        """None when absent; refuses a namespace this tool did not make for this environment."""
        _, output, _ = self.admin('get', 'namespace', NAMESPACE, '--ignore-not-found', '-o', 'json')
        if not output.strip():
            return None
        found = json.loads(output)
        have = found.get('metadata', {}).get('labels', {})
        if any(have.get(key) != value for key, value in labels(environment).items()):
            raise Refused('namespace_exists_and_is_not_ours')
        return found

    def prepare_deployer(self, environment):
        """Create or confirm the namespace and its Role, then a one-hour token of that Role in its own kubeconfig."""
        self.namespace(environment)
        self.admin('apply', '-f', '-', data=documents([namespace_manifest(environment)]))
        self.admin('apply', '-f', '-', data=documents(rbac_manifests(environment)))
        _, token, _ = self.admin('create', 'token', DEPLOYER, '-n', NAMESPACE, '--duration=1h')
        _, raw, _ = self.admin('config', 'view', '--raw', '--minify', '-o', 'json')
        cluster = json.loads(raw)['clusters'][0]
        document = {'apiVersion': 'v1', 'kind': 'Config', 'clusters': [cluster], 'current-context': 'deployer',
                    'users': [{'name': 'deployer', 'user': {'token': token.decode().strip()}}],
                    'contexts': [{'name': 'deployer', 'context': {'cluster': cluster['name'], 'user': 'deployer', 'namespace': NAMESPACE}}]}
        path = self.work / 'deployer.kubeconfig'
        path.unlink(missing_ok=True)
        with open(path, 'x', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
            stream.write(json.dumps(document))
        self.deployer_config = path

    def existing_secrets(self, *, reader=None, check=True):
        code, output, _ = (reader or self.deployer)('get', 'secret', SECRET, '-n', NAMESPACE, '--ignore-not-found', '-o', 'json', check=check)
        if code or not output.strip():
            return {}
        data = {key: base64.b64decode(value).decode() for key, value in (json.loads(output).get('data') or {}).items()}
        match = re.fullmatch(r'redis://:([^@]+)@.*', data.get('REDIS_URL', ''))
        if match:
            data['REDIS_PASSWORD'] = match.group(1)
        return data

    def revisions(self):
        """The release's history as (revision, status, description); empty when not installed. Holds no value."""
        code, output, _ = self.helm('history', APP, '-o', 'json', check=False)
        return [] if code else [{key: row.get(key) for key in ('revision', 'status', 'description')} for row in json.loads(output)]


def requirements(cluster):
    missing = [name for name, target in NEEDED.items() if cluster.admin('get', *target, '-o', 'name', check=False)[0] != 0]
    if missing:
        raise Refused('deployment_is_missing: ' + ', '.join(sorted(missing)))
    return sorted(NEEDED)


def state(cluster):
    """Names, readiness, restarts and image digests of the application's workloads: no log text and no environment value."""
    _, output, _ = cluster.admin('get', 'deployments,pods,gateways.networking.istio.io,virtualservices.networking.istio.io', '-n', NAMESPACE, '-o', 'json')
    result = {'deployments': {}, 'pods': [], 'routes': []}
    for item in json.loads(output).get('items', []):
        kind, name, status = item.get('kind'), item.get('metadata', {}).get('name'), item.get('status') or {}
        if kind == 'Deployment':
            images = [c.get('image') for c in item['spec']['template']['spec']['containers'] if c.get('name') != 'istio-proxy']
            result['deployments'][name] = {'ready': status.get('readyReplicas', 0), 'wanted': item['spec'].get('replicas'), 'images': images}
        elif kind == 'Pod':
            rows = status.get('containerStatuses') or []
            waiting = sorted({(row.get('state', {}).get('waiting') or {}).get('reason') for row in rows} - {None})
            result['pods'].append({'name': name, 'phase': status.get('phase'), 'restarts': sum(row.get('restartCount', 0) for row in rows), 'waiting': waiting})
        elif kind == 'VirtualService':
            result['routes'] += item.get('spec', {}).get('hosts', [])
    return result


def probe(domain, *, opener=urllib.request.urlopen, attempts=1, sleep=time.sleep):
    """The health and readiness answers through the site's own address: status codes and the readiness checks by name."""
    result = {}
    for path in ('/health', '/ready'):
        for attempt in range(attempts):
            try:
                with opener(urllib.request.Request('https://register.%s%s' % (domain, path)), timeout=20) as response:
                    result[path] = {'http': response.status, 'checks': json.loads(response.read()).get('checks')}
            except urllib.error.HTTPError as error:
                result[path] = {'http': error.code, 'checks': None}
            except Exception as error:
                result[path] = {'http': None, 'error': type(error).__name__}
            if result[path].get('http') == 200 or attempt + 1 == attempts:
                break
            sleep(10)
    return result


def smoke_register_listener(host):
    """Check register health through a temporary TLS listener bound to loopback."""
    from http.client import HTTPSConnection
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import ssl
    from tempfile import TemporaryDirectory
    from threading import Thread
    from urllib.error import HTTPError
    from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

    allowed = ('/health', '/ready')
    class ProbeHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.headers.get('Host') != host or self.path not in allowed:
                self.send_error(404)
                return
            upstream = HTTPSConnection(host, timeout=10)
            try:
                upstream.request('GET', self.path)
                self.send_response(upstream.getresponse().status)
                self.end_headers()
            finally:
                upstream.close()

        def log_message(self, *_):
            pass

    with TemporaryDirectory() as directory:
        certificate = Path(directory) / 'cert.pem'
        key = Path(directory) / 'key.pem'
        subprocess.run(
            ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
             '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
             '-keyout', str(key), '-out', str(certificate)],
            capture_output=True, check=True, timeout=15,
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, key)
        client = build_opener(ProxyHandler({}), HTTPSHandler(
            context=ssl.create_default_context(cafile=str(certificate))))
        with HTTPServer(('127.0.0.1', 0), ProbeHandler) as server:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                for path in allowed:
                    request = Request(f'https://localhost:{server.server_port}{path}', headers={'Host': host})
                    with client.open(request, timeout=15) as response:
                        if response.status != 200:
                            raise RuntimeError('Register health probe did not return HTTP 200.')
                for path, requested_host in (('/auth/admin/', host), ('/health', 'unapproved.invalid')):
                    request = Request(f'https://localhost:{server.server_port}{path}',
                                      headers={'Host': requested_host})
                    try:
                        with client.open(request, timeout=5):
                            raise RuntimeError('The listener accepted an unapproved request.')
                    except HTTPError as error:
                        if error.code != 404:
                            raise
            finally:
                server.shutdown()
                thread.join()


def collect(cluster, live_values=()):
    """The application's diagnostics, masked: whole files for the protected store. The installed secret values are read (never printed) so they are masked."""
    try:
        # `check=False`: a failed read here must not overwrite the failed command this collection is about.
        live_values = tuple(live_values) + tuple(value for value in cluster.existing_secrets(reader=cluster.admin, check=False).values() if value)
    except Exception:
        pass                                            # nothing installed, or unreadable: the pattern masker still applies
    files = {}
    for name, argv in DIAGNOSTICS.items():
        code, output, error = cluster.admin(*argv, check=False)
        text = output + (b'\n[stderr]\n' + error if error else b'') + (b'' if code == 0 else b'\n[exit %d]' % code)
        files[name] = diag_safety.protect(text.decode('utf-8', 'replace'), live_values).encode() or b'(no output)\n'
    failed = cluster.work / 'failed-command.txt'
    if failed.is_file():
        files['failed-command.txt'] = diag_safety.protect(failed.read_bytes().decode('utf-8', 'replace'), live_values).encode()
    return files


def deploy(cluster, keycloak, environment, domain, values_file, manifest, *, opener=urllib.request.urlopen, sleep=time.sleep):
    """Install or upgrade the release from the vendored chart and the values file whose rendering was verified."""
    requirements(cluster)
    keycloak.requirements()
    keycloak.check_owned(environment)
    cluster.prepare_deployer(environment)                      # refuses a foreign namespace before anything changes
    application, redis_password = secret_values(cluster.existing_secrets())
    cluster.live = tuple(value for value in application.values() if value) + (redis_password,)
    keycloak.ensure_clients(environment, domain, application['KEYCLOAK_ADMIN_CLIENT_SECRET'], application['IDREPO_CLIENT_SECRET'])
    cluster.deployer('apply', '-f', '-', data=documents(secret_manifests(environment, application, redis_password) + support_manifests(environment, domain, manifest)))
    cluster.deployer('rollout', 'status', 'deployment/' + REDIS, '-n', NAMESPACE, '--timeout=300s')
    cluster.helm('upgrade', '--install', APP, str(SOURCE / 'chart'), '--values', str(values_file), '--wait', '--timeout', '5m', '--history-max', '10')
    return {'revisions': cluster.revisions(), 'state': state(cluster), 'probes': probe(domain, opener=opener, attempts=12, sleep=sleep)}


def rollback(cluster, environment, domain, *, opener=urllib.request.urlopen, sleep=time.sleep):
    """Return the release to the last revision before the current one that was deployed successfully."""
    if cluster.namespace(environment) is None:
        raise Refused('not_installed')
    cluster.prepare_deployer(environment)
    cluster.live = tuple(value for value in cluster.existing_secrets().values() if value)
    earlier = [row['revision'] for row in cluster.revisions()[:-1] if row['status'] in ('deployed', 'superseded')]
    if not earlier:
        raise Refused('no_earlier_successful_revision')
    cluster.helm('rollback', APP, str(earlier[-1]), '--wait', '--timeout', '5m')
    return {'rolled_back_to': earlier[-1], 'revisions': cluster.revisions(), 'state': state(cluster), 'probes': probe(domain, opener=opener, attempts=12, sleep=sleep)}


def remove(cluster, keycloak, environment):
    present = cluster.namespace(environment) is not None
    keycloak.check_owned(environment)                           # refuse before removing anything
    if present:
        cluster.prepare_deployer(environment)
        cluster.helm('uninstall', APP, '--ignore-not-found', '--wait', '--timeout', '3m')
    removed = keycloak.remove_clients(environment)
    if present:
        cluster.admin('delete', 'namespace', NAMESPACE, '--ignore-not-found', '--wait=true', '--timeout=180s')
    return {'namespace_removed': present, 'keycloak_clients_removed': removed, 'namespace_present_after': cluster.namespace(environment) is not None}


def keycloak_pod(cluster):
    """The one running Keycloak pod and its Keycloak container; anything else is refused, so nothing is copied into the wrong place."""
    _, output, _ = cluster.admin('get', 'pods', '-n', 'keycloak', '-o', 'json')
    pods = [pod for pod in json.loads(output).get('items', []) if (pod.get('status') or {}).get('phase') == 'Running' and
            any(c.get('name') == 'keycloak' for c in (pod.get('spec') or {}).get('containers', []))]
    if len(pods) != 1:
        raise Refused('keycloak_pod_not_exactly_one')
    return pods[0]['metadata']['name']


def face_login(cluster, keycloak, environment, domain, work, *, opener=urllib.request.urlopen, sleep=time.sleep, wait=180):
    """Steps 3 and 4 of the pinned kit-keycloak-setup.md. Changes only a file in Keycloak's deployments folder and realm APP_REALM; restarts nothing."""
    if cluster.namespace(environment) is None or APP not in state(cluster)['deployments']:
        raise Refused('register_not_installed')
    if not keycloak.check_owned(environment):
        raise Refused('register_id_realm_missing_deploy_first')
    redeem = cluster.existing_secrets(reader=cluster.admin).get('FACE_LOGIN_REDEEM_SECRET')
    if not redeem:
        raise Refused('face_login_secret_missing_deploy_first')
    result = {}
    pod = keycloak_pod(cluster)
    _, output, _ = cluster.admin('exec', '-n', 'keycloak', pod, '-c', 'keycloak', '--', 'sha256sum', FACE_JAR_PATH, check=False)
    if output.split()[:1] == [FACE_JAR['sha256'].encode()]:
        result['jar'] = 'already_present'
    else:
        with opener(urllib.request.Request(pin()['source']['repository'] + FACE_JAR['path']), timeout=120) as response:
            jar = response.read()
        if hashlib.sha256(jar).hexdigest() != FACE_JAR['sha256']:
            raise Refused('face_jar_checksum_mismatch')
        # A name without .jar first, so Keycloak's deployment scanner never sees a partly written file; then one rename.
        cluster.admin('exec', '-i', '-n', 'keycloak', pod, '-c', 'keycloak', '--', 'sh', '-c',
                      'cat > "$1.part" && mv "$1.part" "$1"', 'sh', FACE_JAR_PATH, data=jar)
        _, output, _ = cluster.admin('exec', '-n', 'keycloak', pod, '-c', 'keycloak', '--', 'sha256sum', FACE_JAR_PATH)
        if output.split()[:1] != [FACE_JAR['sha256'].encode()]:
            raise Refused('face_jar_copy_mismatch')
        result['jar'] = 'installed'
    for _ in range(wait // 5):
        code, _, _ = cluster.admin('exec', '-n', 'keycloak', pod, '-c', 'keycloak', '--', 'test', '-e', FACE_JAR_PATH + '.failed', check=False)
        if code == 0:                                   # Keycloak tried this jar and gave up; a copy of the same file will not change that
            raise Refused('face_jar_failed_to_deploy')
        if keycloak.provider_loaded(FACE_PROVIDER):
            break
        sleep(5)
    else:
        raise Refused('face_provider_not_loaded')
    result['provider'] = 'loaded'
    result.update(keycloak.face_flow({'appBase': 'https://register.' + domain, 'appInternalBase': 'http://register-id.register-id', 'redeemSecret': redeem}))
    try:
        with opener(urllib.request.Request('https://register.%s/keycloak-face/register-id-face.js' % domain), timeout=30) as response:
            result['face_script_http'] = response.status
    except urllib.error.HTTPError as error:
        result['face_script_http'] = error.code
    except OSError:
        result['face_script_http'] = 0
    return result


def accepted(result):
    probes = result.get('probes') or {}
    return all((probes.get(path) or {}).get('http') == 200 for path in ('/health', '/ready'))


# --- the run ------------------------------------------------------------------------------------------------------------------------
def held_environment(store, environment, chain_id, changing=False):
    """The chain state, only when `chain_id` holds the environment and its MOSIP stage is verified; for a change, also only when no teardown has started."""
    import chain_ownership
    import chain_state_store
    verifier = {'storage_protection_verifier': store.storage_protection_verifier}
    arguments = (store.client, store.bucket, store.account_id, store.kms_key_arn, environment)
    state_, _, _ = chain_state_store.ChainStateStore(*arguments, chain_id, **verifier).read()
    chain_ownership.ChainOwnership(*arguments, **verifier).require_owner(chain_id=chain_id, deployment_generation=state_['deployment_generation'],
                                                                         revision=state_['revision'], authorization_id=chain_id)
    history = state_['stages'].get('mosip') or []
    if not history or history[-1][-1] != 'verified':
        raise Refused('mosip_stage_is_not_verified')
    if not state_['stages'].get('hosts'):
        raise Refused('deployment_stages_incomplete')
    if changing:
        import deployment_lifecycle
        if deployment_lifecycle.teardown_started(state_):
            raise Refused('teardown_has_started')
    return state_


def retain(store, environment, chain_id, work, files):
    """Write one new set of evidence under the first free `app/repair/<n>` attempt."""
    import chain_stage_interface
    import chain_stage_output
    for name, data in files.items():
        (work / name).write_bytes(data or b'(no output)\n')
    names = ['summary.json'] + sorted(name for name in files if name != 'summary.json')    # written first: it claims the attempt number

    def key(number):
        return chain_stage_interface.evidence_prefix(environment, chain_id, 'app', 'repair', number) + 'summary.json'

    def taken(number):
        try:
            store.client.head_object(Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Key=key(number))
            return True
        except Exception:
            return False

    def another_runs(number):
        """True only when the attempt's summary exists and is not the one this run wrote: someone else claimed the number first."""
        try:
            stored = store.client.get_object(Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Key=key(number))['Body'].read()
        except Exception:
            return False
        return stored != (work / 'summary.json').read_bytes()
    for number in range(1, 1001):
        if taken(number):
            continue
        try:
            chain_stage_output.retain(environment, chain_id, 'app', 'repair', number, work, names, store=store)
            return number
        except Exception:
            if not another_runs(number):           # this run's own partial write, or no claim at all: the failure is real, and is reported
                raise
    raise Refused('no_free_evidence_attempt')


def assert_public_change_allowed(operation, entry_state):
    """While the public entry exists the application may be updated or rolled back, not removed; an unreadable entry refuses any change."""
    if operation not in CHANGES or entry_state in ('absent', 'closed'):
        return
    if entry_state not in ('published', 'partial'):
        raise Refused('public_entry_state_unavailable')
    if operation == 'remove':
        raise Refused('public_register_removal_requires_unpublish')


def guard_public_update(environment, domain, config, operation, *, entry_may_exist=True):
    """Check the live entry under the environment guard before preparing a mutation."""
    if operation not in CHANGES or not entry_may_exist:
        return 'absent'
    import public_entry_status
    balancer, records, ingress, orphans = public_entry_status.read(environment, domain, config['dns']['hosted_zone_id'], config['aws']['region'])
    entry_state, _ = public_entry_status.classify(balancer, records, domain, ingress, orphans)
    assert_public_change_allowed(operation, entry_state)
    return entry_state


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--operation', choices=OPERATIONS, required=True)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--image-digest', default='')
    parser.add_argument('--helm', type=Path, required=True)
    parser.add_argument('--kubectl', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--register-listener-smoke', action='store_true')
    parser.add_argument('--if-absent', action='store_true', help='deploy only when the application is not installed')
    args = parser.parse_args(argv)
    if args.register_listener_smoke and args.operation != 'status':
        parser.error('The register listener smoke test requires status.')
    os.umask(0o077)
    credential_redaction.configure_or_protected()
    phase, summary = 'inputs', {'operation': args.operation, 'environment': args.environment}
    try:
        if not CHAIN.fullmatch(args.chain_id):
            raise Refused('chain_id_is_not_a_chain_id')
        import chain_authorization_dispatch as dispatch
        import chain_stage_output
        import kit_environments as ke
        config = ke.load()
        selected = ke.environment(args.environment, config)
        if selected['profile'] not in PROFILES:
            raise Refused('profile_is_not_supported')
        domain = selected['domain']
        manifest = pin()
        digest = image_digest(manifest, args.image_digest)
        summary.update(chain_id=args.chain_id, host='register.' + domain, chart_commit=manifest['source']['commit'])
        if args.operation in ('check', 'deploy'):          # the other operations act on what is installed, which `state` shows
            summary['image_digest'] = digest
        args.work.mkdir(parents=True, exist_ok=True, mode=0o700)
        phase = 'render'
        rendered, values_file = render(args.helm, values(domain, args.environment, digest, manifest), manifest, args.work)
        summary['rendered_sha256'] = hashlib.sha256(rendered.encode()).hexdigest()
        phase = 'gate'
        store = dispatch.authorization_store(args.environment, config)
        chain = held_environment(store, args.environment, args.chain_id, changing=args.operation in CHANGES + ('check',))     # a check answers whether a change would be accepted
        guard_public_update(args.environment, domain, config, args.operation,
                                  entry_may_exist=bool(selected.get('public_applications') or chain.get('stages', {}).get('public-entry')))
        phase = 'access'
        kubeconfig = args.work / 'admin.kubeconfig'
        kubeconfig.unlink(missing_ok=True)
        with open(kubeconfig, 'xb', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
            stream.write(chain_stage_output.read(args.environment, args.chain_id, 'hosts', 'deploy', len(chain['stages']['hosts']), 'hosts/main.kubeconfig', store=store))
        cluster = Cluster(args.helm, args.kubectl, kubeconfig, args.work)

        def keycloak():
            import small_vpn_journey                            # the same read the Kit's credential retrieval uses
            _, password = small_vpn_journey.read_chain_credentials(args.environment, args.chain_id, config=config)
            return Keycloak('https://iam.%s/auth' % domain, 'admin', password)

        phase = args.operation
        failure = None
        try:
            if args.operation == 'check':
                summary['present'] = requirements(cluster)
                summary['installed'] = cluster.namespace(args.environment) is not None
                api = keycloak()
                api.requirements()
                api.check_owned(args.environment)
                summary['result'] = 'ready'
            elif args.operation == 'deploy' and args.if_absent and cluster.namespace(args.environment) is not None and APP in state(cluster)['deployments']:
                summary['result'] = 'already_installed'        # a lifecycle run never replaces the image someone chose
            elif args.operation == 'deploy':
                result = deploy(cluster, keycloak(), args.environment, domain, values_file, manifest)
                summary.update(result, result='deployed' if accepted(result) else 'applied_but_not_healthy')
            elif args.operation == 'face-login':
                summary['face_login'] = face_login(cluster, keycloak(), args.environment, domain, args.work)
                summary['result'] = 'face_login_ready' if summary['face_login'].get('face_script_http') == 200 else 'face_login_set_but_script_unreachable'
            elif args.operation == 'rollback':
                result = rollback(cluster, args.environment, domain)
                summary.update(result, result='rolled_back' if accepted(result) else 'rolled_back_but_not_healthy')
            elif args.operation == 'status':
                installed = cluster.namespace(args.environment) is not None
                summary.update(installed=installed, result='reported')
                if installed:
                    summary.update(state=state(cluster), probes=probe(domain))
                if args.register_listener_smoke:
                    if not installed:
                        raise Refused('register_not_installed')
                    smoke_register_listener('register.' + domain)
                    summary['register_listener_verified'] = True
            elif args.operation == 'remove':
                summary.update(remove(cluster, keycloak(), args.environment), result='removed')
            else:
                summary['result'] = 'collected' if cluster.namespace(args.environment) is not None else 'not_installed'
        except Exception as error:
            failure = error
        # Logs and descriptions whenever a change failed or left the application unhealthy, and on request.
        files = {}
        if args.operation == 'diagnose' or (args.operation in CHANGES and (failure or summary.get('result') not in ('deployed', 'already_installed', 'rolled_back', 'removed', 'face_login_ready'))):
            try:
                files.update(collect(cluster, cluster.live))
            except Exception as error:
                summary['diagnostics'] = 'could_not_collect: ' + type(error).__name__
        if failure:
            summary['result'] = 'failed'
            summary['reason'] = str(failure) if isinstance(failure, Refused) else type(failure).__name__
        files['summary.json'] = (json.dumps(summary, indent=1, sort_keys=True) + '\n').encode()
        if args.operation in CHANGES or args.operation == 'diagnose':      # a check or a status read writes nothing
            phase = 'retain'
            summary['retained_as'] = 'app/repair/%d' % retain(store, args.environment, args.chain_id, args.work, files)
    except Exception as error:
        summary.update(result='failed', phase=phase, reason=str(error) if isinstance(error, Refused) else type(error).__name__)
    print(json.dumps(summary, indent=1, sort_keys=True))
    return 0 if summary.get('result') in ('ready', 'deployed', 'already_installed', 'rolled_back', 'reported', 'removed', 'collected', 'not_installed', 'face_login_ready') else 2


if __name__ == '__main__':
    raise SystemExit(main())

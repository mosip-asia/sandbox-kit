"""Draft public ingress policy for the pinned register-id application.

The reviewed public-entry path renders these blocks on a dedicated listener.
The private 443 listener remains separate.
"""

import ipaddress
import re


# Any digest from the application's own repository may be public; the route allow-list below bounds what is reachable.
REGISTER_ID_REPOSITORY = 'ghcr.io/mosip-asia/dpi-register-id'
_REGISTER_IMAGE = re.compile(re.escape(REGISTER_ID_REPOSITORY) + r'@sha256:[0-9a-f]{64}\Z')
_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')

# Paths in dpi-register-id revision 5e0b3df5df1fc5d79a9b277b6a361b0a68d15074 (v0.1.0). /keycloak-face/ is the face script the Keycloak login page loads.
# People log in to register-id in its own realm, register-id (app_register_id.APP_REALM); the mosip realm's login pages stay private.
# /login is where a failed login lands; /api/me is My ID's own record; /api/prove/lookup is the Prove page's ID check.
# Staff and Desk routes are listed separately below.
_REGISTER_GET = ('/', '/prove', '/id', '/login', '/api/login/start', '/api/login/callback',
                 '/api/login/session', '/api/me', '/api/me/activity')
_REGISTER_POST = ('/api/login/logout', '/api/attempts', '/api/face/challenge',
                  '/api/enroll/ticket', '/api/enroll', '/api/authenticate', '/api/applications', '/api/prove/lookup')
_REGISTER_PREFIX = ('/enroll/', '/prove/', '/id/', '/assets/', '/models/', '/keycloak-face/')
_REGISTER_LOCATIONS = (tuple(('=', path, 'GET') for path in _REGISTER_GET) +
                       tuple(('=', path, 'POST') for path in _REGISTER_POST) +
                       tuple(('^~', path, 'GET') for path in _REGISTER_PREFIX) +
                       (('~', r'^/api/me/activity/[A-Za-z0-9_-]+/not-me$', 'POST'),))
# Staff and Desk, opened publicly at the register-id team's request. The app's own staff login and role checks protect these.
_STAFF_LOCATIONS = (
    ('=', '/staff', 'GET'), ('=', '/desk', 'GET'), ('=', '/admin', 'GET'),
    ('=', '/api/desk/login/start', 'GET'), ('=', '/api/desk/login/callback', 'GET'),
    ('=', '/api/desk/session', 'GET'), ('=', '/api/desk/logout', 'POST'),
    ('=', '/api/staff', 'GET POST'), ('=', '/api/citizens', 'GET'), ('=', '/api/checks', 'GET'),
    ('=', '/api/reports', 'GET'), ('=', '/api/audit', 'GET'),
    ('~', r'^/api/citizens/[A-Za-z0-9-]+(/checks)?$', 'GET'),
    ('~', r'^/api/citizens/[A-Za-z0-9-]+/(lock|login-disabled|demographics|delete-face)$', 'POST'),
    ('~', r'^/api/staff/[A-Za-z0-9-]+/role$', 'POST'),
    ('~', r'^/api/staff/[A-Za-z0-9-]+$', 'DELETE'),
    ('~', r'^/api/reports/[A-Za-z0-9_-]+/(open|checked)$', 'POST'),
)
_REGISTER_LOCATIONS = _REGISTER_LOCATIONS + _STAFF_LOCATIONS
_GET_ONLY_NO_HEAD = frozenset({
    '/auth/realms/register-id/protocol/openid-connect/logout',
    '/auth/realms/register-id/login-actions/restart',
})
_AUTH_POLICIES = {
    'mosip-keycloak': ('iam', (
        ('=', '/auth/realms/register-id/protocol/openid-connect/auth', 'GET'),
        ('=', '/auth/realms/register-id/protocol/openid-connect/logout', 'GET'),
        ('=', '/auth/realms/register-id/login-actions/restart', 'GET'),
        ('=', '/auth/realms/register-id/login-actions/authenticate', 'GET POST'),
        ('=', '/auth/realms/register-id/login-actions/required-action', 'GET POST'),
        ('^~', '/auth/resources/', 'GET'),
    )),
}
# Adding an approved application requires a reviewed fixed hostname and route
# policy in code. Configuration can select only keys in this registry.
_APPLICATION_POLICIES = {'register-id': ('register', _REGISTER_LOCATIONS, ('mosip-keycloak',))}
APPROVED_APPLICATIONS = frozenset(_APPLICATION_POLICIES) | {'iam'}


def require_reviewed_register_deployment(deployment, environment):
    """Refuse a foreign or unconverged register-id Deployment before publication.

    It does not itself verify Pods, Services, Istio routing or login.
    """
    try:
        meta, spec, status = deployment['metadata'], deployment['spec'], deployment['status']
        labels = meta['labels']
        template = spec['template']
        pod_labels = template['metadata']['labels']
        pod_spec = template['spec']
        containers = pod_spec['containers']
        replicas = spec['replicas']
        generation, observed = meta['generation'], status['observedGeneration']
        identity = {'sandbox-kit.mosip.io/environment': environment, 'sandbox-kit.mosip.io/app': 'register-id'}
        valid = (meta['name'] == 'register-id' and meta['namespace'] == 'register-id' and
                 all(labels.get(k) == v and pod_labels.get(k) == v for k, v in identity.items()) and
                 isinstance(environment, str) and _LABEL.fullmatch(environment) is not None and
                 isinstance(containers, list) and len(containers) == 1 and
                 containers[0]['name'] == 'register-id' and _REGISTER_IMAGE.fullmatch(containers[0]['image']) is not None and
                 not pod_spec.get('initContainers') and type(replicas) is int and replicas > 0 and
                 type(generation) is int and generation > 0 and type(observed) is int and observed >= generation and
                 all(type(status.get(k)) is int and status[k] == replicas for k in ('replicas', 'updatedReplicas', 'readyReplicas', 'availableReplicas')) and
                 type(status.get('unavailableReplicas', 0)) is int and status.get('unavailableReplicas', 0) == 0)
    except (KeyError, TypeError, AttributeError, IndexError):
        valid = False
    if not valid:
        raise ValueError('Register-id Deployment is foreign or not converged')


def _location(path, methods, host, modifier='='):
    # The canonical nginx URI is forwarded, so a normalized location decision
    # cannot be followed by forwarding a different, raw path to Istio.
    # nginx's limit_except GET also permits HEAD; these two state-changing IAM
    # endpoints must accept only GET, including before a request reaches Keycloak.
    head_guard = ('            if ($request_method = HEAD) { return 405; }\n'
                  if modifier == '=' and methods == 'GET' and path in _GET_ONLY_NO_HEAD else '')
    return f'''        location {modifier} {path} {{
            limit_except {methods} {{ deny all; }}
{head_guard}            proxy_http_version 1.1;
            proxy_set_header Host {host};
            proxy_set_header X-Forwarded-Host {host};
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-Port 443;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header Forwarded "";
            proxy_set_header X-Original-URL "";
            proxy_set_header X-Original-URI "";
            proxy_set_header X-Rewrite-URL "";
            proxy_set_header X-Forwarded-Prefix "";
            proxy_set_header X-Forwarded-Server "";
            proxy_set_header X-Forwarded-Ssl "";
            proxy_set_header X-Envoy-Original-Path "";
            proxy_set_header X-HTTP-Method-Override "";
            proxy_pass http://myInternalIngressUpstream$uri$is_args$args;
        }}
'''


def render_public_servers(domain, address, applications, port=8443):
    """Render isolated HTTPS virtual hosts, or nothing when no app is selected.

    Callers must validate environment ownership and bind this listener only to
    the reviewed public entry point. No arbitrary host or backend is accepted.
    """
    if not isinstance(applications, (list, tuple)) or any(not isinstance(x, str) for x in applications):
        raise ValueError('Applications must be a list of approved names')
    if len(set(applications)) != len(applications) or set(applications) - APPROVED_APPLICATIONS:
        raise ValueError('Applications must be unique approved names')
    if not applications:
        return ''
    if (not isinstance(domain, str) or len(domain) > 240 or
            not all(_LABEL.fullmatch(label) for label in domain.split('.'))):
        raise ValueError('Invalid environment domain')
    if not isinstance(address, str):
        raise ValueError('Invalid private listener address')
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        raise ValueError('Invalid private listener address') from None
    networks = (ipaddress.ip_network('10.0.0.0/8'), ipaddress.ip_network('172.16.0.0/12'),
                ipaddress.ip_network('192.168.0.0/16'))
    if ip.version != 4 or not any(ip in network for network in networks) or type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError('A private IPv4 address and an unprivileged port are required')
    listener = f'{ip}:{port}'
    # Unknown SNI has no certificate response. Matching SNI with a different
    # HTTP Host is also refused, rather than falling into a private default.
    result = f'''    server {{
        listen {listener} ssl default_server;
        ssl_reject_handshake on;
        return 421;
    }}
'''
    policies = []
    dependencies = set()
    for app in applications:
        if app == 'iam':
            dependencies.add('mosip-keycloak')
            continue
        label, locations, needed = _APPLICATION_POLICIES[app]
        policies.append((label, locations))
        dependencies.update(needed)
    for dependency in sorted(dependencies):
        policies.append(_AUTH_POLICIES[dependency])
    if len({label for label, _ in policies}) != len(policies):
        raise ValueError('Approved public policies must have distinct hosts')
    for label, locations in policies:
        host = label + '.' + domain
        result += f'''    server {{
        listen {listener} ssl;
        server_name {host};
        access_log off;
        if ($ssl_server_name != $host) {{ return 421; }}
        if ($request_uri ~* "^[^?]*(%|\\\\|;)") {{ return 400; }}
        location / {{ return 404; }}
'''
        for modifier, path, methods in locations:
            result += _location(path, methods, host, modifier)
        result += '    }\n'
    return result

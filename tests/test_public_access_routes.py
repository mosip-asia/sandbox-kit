"""Exercise the draft policy with real nginx and a synthetic upstream."""
import http.server
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from public_access_routes import render_public_servers, require_reviewed_register_deployment, REGISTER_ID_REPOSITORY
import public_access_routes as policy
import reference_host
import reference_transport


class Configuration(unittest.TestCase):
    def test_public_policy_is_bound_to_a_converged_reviewed_application(self):
        import copy
        import json
        manifest = json.loads((KIT / 'scripts/diagnostics/register-id/source-manifest.json').read_text())
        self.assertEqual(manifest['image']['repository'], REGISTER_ID_REPOSITORY)
        pinned = REGISTER_ID_REPOSITORY + '@' + manifest['image']['digest']
        labels = {'sandbox-kit.mosip.io/environment': 'example-rdi', 'sandbox-kit.mosip.io/app': 'register-id'}
        deployment = {'metadata': {'name': 'register-id', 'namespace': 'register-id', 'labels': labels, 'generation': 7},
                      'spec': {'replicas': 1, 'template': {'metadata': {'labels': labels}, 'spec': {'containers': [
                          {'name': 'register-id', 'image': pinned}]}}},
                      'status': {'observedGeneration': 7, 'replicas': 1, 'updatedReplicas': 1, 'readyReplicas': 1, 'availableReplicas': 1}}
        require_reviewed_register_deployment(deployment, 'example-rdi')
        deployment['spec']['template']['spec']['containers'][0]['image'] = REGISTER_ID_REPOSITORY + '@sha256:' + '0' * 64
        require_reviewed_register_deployment(deployment, 'example-rdi')          # another release from the same repository
        for change in ('image', 'sidecar', 'stale', 'not_ready', 'owner', 'init'):
            candidate = copy.deepcopy(deployment)
            if change == 'image':
                candidate['spec']['template']['spec']['containers'][0]['image'] = 'ghcr.io/example/other@sha256:' + '0' * 64
            elif change == 'sidecar':
                candidate['spec']['template']['spec']['containers'].append({'name': 'other', 'image': 'example.invalid/other'})
            elif change == 'stale':
                candidate['status']['observedGeneration'] = 6
            elif change == 'not_ready':
                candidate['status']['readyReplicas'] = 0
            elif change == 'owner':
                candidate['metadata']['labels']['sandbox-kit.mosip.io/environment'] = 'another-rdi'
            else:
                candidate['spec']['template']['spec']['initContainers'] = [{'name': 'other'}]
            with self.subTest(change=change), self.assertRaises(ValueError):
                require_reviewed_register_deployment(candidate, 'example-rdi')

    def test_private_by_default_and_selection_is_closed(self):
        self.assertEqual(render_public_servers('env.example.org', '10.0.0.1', []), '')
        for selection in (['kibana'], ['register-id', 'register-id'], ['register-id', 'kafka'], 'register-id', [None]):
            with self.subTest(selection=selection), self.assertRaises(ValueError):
                render_public_servers('env.example.org', '10.0.0.1', selection)

    def test_multiple_reviewed_policy_entries_share_one_listener_and_auth_host(self):
        # This temporary policy is a test fixture, not an approved product app.
        extra = ('resident', (('=', '/', 'GET'),), ('mosip-keycloak',))
        with patch.dict(policy._APPLICATION_POLICIES, {'fixture-app': extra}), \
             patch.object(policy, 'APPROVED_APPLICATIONS', frozenset({'register-id', 'fixture-app'})):
            rendered = render_public_servers('env.example.org', '10.0.0.1', ['register-id', 'fixture-app'])
        self.assertEqual(rendered.count('listen 10.0.0.1:8443 ssl default_server;'), 1)
        self.assertEqual(rendered.count('server_name iam.env.example.org;'), 1)
        self.assertIn('server_name register.env.example.org;', rendered)
        self.assertIn('server_name resident.env.example.org;', rendered)
        self.assertNotIn('server_name kibana.env.example.org;', rendered)

    def test_rejects_untrusted_listener_and_host_values(self):
        for domain, address, port in [('env.example.org;return 200', '10.0.0.1', 8443),
                                      ('*.example.org', '10.0.0.1', 8443),
                                      ('env.example.org', '8.8.8.8', 8443),
                                      ('env.example.org', '127.0.0.1', 8443),
                                      ('env.example.org', '10.0.0.1', True)]:
            with self.subTest(domain=domain, address=address, port=port), self.assertRaises(ValueError):
                render_public_servers(domain, address, ['register-id'], port)

    def test_main_host_renderer_keeps_the_private_listener_and_adds_only_the_isolated_one(self):
        config = {'account': '111122223333', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17,
                  'private_ip': '10.0.3.10', 'environment': 'example-rdi', 'domain': 'example-rdi.sandbox.example.org',
                  'kind': 'mosip', 'node_ips': ['10.0.3.11'], 'control_ips': ['10.0.3.11'],
                  'public_hosts': ['api.example-rdi.sandbox.example.org']}
        private = reference_host.nginx_configuration(config)
        self.assertNotIn('10.0.3.10:8443', private)
        self.assertEqual(private, reference_host.nginx_configuration(dict(config, public_applications=[])))
        public = reference_host.nginx_configuration(dict(config, public_applications=['register-id']))
        self.assertIn('listen 10.0.3.10:443 ssl default', public)
        self.assertIn('listen 10.0.3.10:8443 ssl default_server', public)
        self.assertIn('server_names_hash_bucket_size 512;', public)
        self.assertIn('server_name register.example-rdi.sandbox.example.org;', public)
        self.assertIn('server_name iam.example-rdi.sandbox.example.org;', public)
        self.assertIn('location = /api/staff {', public)
        for selection in (['kibana'], ['register-id', 'register-id'], 'register-id'):
            with self.subTest(selection=selection), self.assertRaises(ValueError):
                reference_host.nginx_configuration(dict(config, public_applications=selection))
        with self.assertRaises(ValueError):
            reference_host.nginx_configuration(dict(config, kind='observation', public_applications=['register-id']))

    def test_host_requires_reviewed_route_source_before_rendering_it(self):
        import hashlib
        import json
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / 'source-manifest.json'
            manifest.write_bytes(b'upstream templates')
            lock = root / 'lock.json'
            lock.write_text(json.dumps({'reference_host_bootstrap': {
                'source_manifest_sha256': hashlib.sha256(manifest.read_bytes()).hexdigest()}}))
            config = root / 'config.json'
            config.write_text(json.dumps({'public_applications': ['register-id']}))
            args = ['reference_host.py', '--kind', 'nginx', '--configuration', str(config),
                    '--lock', str(lock), '--lock-sha256', hashlib.sha256(lock.read_bytes()).hexdigest(),
                    '--helper-sha256', hashlib.sha256(Path(reference_host.__file__).read_bytes()).hexdigest(),
                    '--source-directory', str(root)]
            with patch.object(reference_host, 'SOURCE', root), patch.object(reference_host, 'validate_identity'), patch.object(reference_host, 'sources'), \
                 patch.object(reference_host, 'nginx_configuration'), patch.object(sys, 'argv', args):
                with self.assertRaisesRegex(ValueError, 'Public route helper differs'):
                    reference_host.main()
            digest = hashlib.sha256((KIT / 'scripts/operations/public_access_routes.py').read_bytes()).hexdigest()
            with patch.object(reference_host, 'SOURCE', root), patch.object(reference_host, 'validate_identity'), patch.object(reference_host, 'sources'), \
                 patch.object(reference_host, 'nginx_configuration'), patch.object(sys, 'argv', args + ['--public-routes-sha256', digest]):
                reference_host.main()

    def test_transport_binds_route_helper_to_the_review(self):
        import hashlib
        digest = hashlib.sha256((KIT / 'scripts/operations/public_access_routes.py').read_bytes()).hexdigest()
        source_hashes = reference_transport.source_hashes()
        self.assertEqual(source_hashes['scripts/operations/public_access_routes.py'], digest)
        for name in ('sandbox-kit.config.json', 'scripts/implementation/kit_environments.py'):
            self.assertEqual(source_hashes[name], hashlib.sha256((KIT / name).read_bytes()).hexdigest())
        with tempfile.TemporaryDirectory() as directory:
            transport = reference_transport.Transport.__new__(reference_transport.Transport)
            transport.args = types.SimpleNamespace(work=Path(directory))
            transport.review = {'source_hashes': {'scripts/operations/reference_host.py': '1' * 64,
                                                 'scripts/operations/public_access_routes.py': digest}}
            commands = []
            transport.copy = lambda *args: None
            transport.remote = lambda name, command: commands.append(command)
            transport.configure('main-support', 'nginx', {'public_applications': ['register-id']})
            self.assertIn('--public-routes-sha256 ' + digest, commands[0])
            transport.review['source_hashes']['scripts/operations/public_access_routes.py'] = 'invalid'
            with self.assertRaisesRegex(ValueError, 'digest required'):
                transport.configure('main-support', 'nginx', {'public_applications': ['register-id']})
            self.assertEqual(len(commands), 1)

    def test_reviewed_selection_must_match_configuration_before_main_rendering(self):
        ref = {'id': 'example-rdi', 'account': '111122223333', 'region': 'ap-south-1',
               'domain': 'example-rdi.example.org', 'hosts': {'rancher': 'rancher.example-rdi.example.org',
                                                               'iam-observ': 'iam-observ.example-rdi.example.org'}}
        hosts = {'example-rdi-main-support-1': {'id': 'i-' + '1' * 17, 'private_ip': '10.0.3.10'},
                 'example-rdi-main-control-1': {'id': 'i-' + '2' * 17, 'private_ip': '10.0.3.11'}}
        review = {'main_public_hosts': ['api.example-rdi.example.org'], 'public_applications': ['register-id']}
        # Simulate the future selection resolver after its lifecycle gate is implemented.
        with patch.object(reference_transport, 'reference_identity', return_value=ref), \
             patch.object(reference_transport.ke, 'selected_public_applications', return_value=['register-id']):
            result = reference_transport.nginx_config(hosts, review, 'main')
            self.assertEqual(result['public_applications'], ['register-id'])
            with self.assertRaisesRegex(ValueError, 'differ from the registered'):
                reference_transport.nginx_config(hosts, dict(review, public_applications=[]), 'main')


@unittest.skipUnless(shutil.which('nginx') and shutil.which('openssl'), 'nginx and openssl are required')
class NginxPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=env.example.org', '-keyout', str(root / 'key.pem'),
                        '-out', str(root / 'cert.pem')], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        class Upstream(http.server.BaseHTTPRequestHandler):
            def answer(self):
                cls.last = (self.path, dict(self.headers))
                self.send_response(204)
                self.end_headers()
            do_GET = do_POST = do_DELETE = answer
            def log_message(self, *args):
                pass

        cls.upstream = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
        cls.thread = threading.Thread(target=cls.upstream.serve_forever, daemon=True)
        cls.thread.start()
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            cls.port = s.getsockname()[1]
        blocks = render_public_servers('env.example.org', '10.0.0.1', ['register-id'], cls.port)
        blocks = blocks.replace('10.0.0.1:', '127.0.0.1:')
        conf = f'''worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/error.log;
events {{ worker_connections 32; }}
http {{
    access_log off;
    ssl_certificate {root}/cert.pem;
    ssl_certificate_key {root}/key.pem;
    upstream myInternalIngressUpstream {{ server 127.0.0.1:{cls.upstream.server_port}; }}
{blocks}
}}
'''
        (root / 'nginx.conf').write_text(conf)
        check = subprocess.run(['nginx', '-t', '-p', str(root), '-c', str(root / 'nginx.conf')], capture_output=True, text=True)
        if check.returncode:
            cls.upstream.shutdown()
            cls.upstream.server_close()
            cls.temp.cleanup()
            raise AssertionError(check.stderr)
        cls.proc = subprocess.Popen(['nginx', '-p', str(root), '-c', str(root / 'nginx.conf'), '-g', 'daemon off;'],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                with socket.create_connection(('127.0.0.1', cls.port), timeout=.1):
                    break
            except OSError:
                time.sleep(.02)
        else:
            cls.tearDownClass()
            raise AssertionError('nginx did not start')

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=5)
        cls.upstream.shutdown()
        cls.upstream.server_close()
        cls.thread.join(timeout=5)
        cls.temp.cleanup()

    def request(self, sni, host, path, method='GET', headers=''):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection(('127.0.0.1', self.port), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=sni) as conn:
                conn.sendall(f'{method} {path} HTTP/1.1\r\nHost: {host}\r\n{headers}Connection: close\r\nContent-Length: 0\r\n\r\n'.encode())
                return int(conn.recv(1024).split(b' ', 2)[1])

    def test_unknown_sni_produces_the_curl_tls_error_used_by_public_probe(self):
        host = 'public-entry-unrecognized.env.example.org'
        result = subprocess.run(['curl', '--disable', '--noproxy', '*', '--silent', '--show-error', '--max-time', '5',
                                 '--resolve', '%s:%d:127.0.0.1' % (host, self.port), '--output', '/dev/null',
                                 '--write-out', '%{http_code}', '--', 'https://%s:%d/' % (host, self.port)],
                                capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 35, result.stderr)

    def test_fresh_account_hostname_fits_reference_hash(self):
        root = Path(self.temp.name)
        domain = 'sandboxkit.sandbox.example.org'
        config = {'account': '111122223333', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17,
                  'private_ip': '10.0.3.10', 'environment': 'sandboxkit', 'domain': domain,
                  'kind': 'mosip', 'node_ips': ['10.0.3.11'], 'control_ips': ['10.0.3.11'],
                  'public_hosts': [label + '.' + domain for label in ('api', 'prereg', 'pmp', 'admin')]}
        text = reference_host.nginx_configuration(config)
        self.assertIn('server_names_hash_bucket_size 512;', text)
        text = text.replace('user www-data;', '')
        if not Path('/usr/lib/nginx/modules/ngx_stream_module.so').exists():
            text = text.replace('load_module /usr/lib/nginx/modules/ngx_stream_module.so;', '')
        text = text.replace('pid /run/nginx.pid;', f'pid {root}/long.pid;')
        text = text.replace('access_log /var/log/nginx/access.log;', 'access_log off;')
        text = text.replace('error_log /var/log/nginx/error.log;', f'error_log {root}/long-error.log;')
        text = text.replace('/etc/sandbox-kit/tls/fullchain.pem', str(root / 'cert.pem'))
        text = text.replace('/etc/sandbox-kit/tls/privkey.pem', str(root / 'key.pem'))
        for index, port in enumerate((9000, 443, 5432, 61616, 6443, 9345)):
            text = text.replace(f'listen 10.0.3.10:{port}', f'listen 127.0.0.1:{20000 + index}')
        path = root / 'long-names.conf'
        path.write_text(text)
        result = subprocess.run(['nginx', '-t', '-p', str(root), '-c', str(path)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_composed_main_configuration_passes_nginx_syntax_check(self):
        root = Path(self.temp.name)
        config = {'account': '111122223333', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17,
                  'private_ip': '10.0.3.10', 'environment': 'example-rdi', 'domain': 'example-rdi.sandbox.example.org',
                  'kind': 'mosip', 'node_ips': ['10.0.3.11'], 'control_ips': ['10.0.3.11'],
                  'public_hosts': ['api.example-rdi.sandbox.example.org'], 'public_applications': ['register-id']}
        text = reference_host.nginx_configuration(config)
        text = text.replace('user www-data;', '')
        if not Path('/usr/lib/nginx/modules/ngx_stream_module.so').exists():
            text = text.replace('load_module /usr/lib/nginx/modules/ngx_stream_module.so;', '')
        text = text.replace('pid /run/nginx.pid;', f'pid {root}/main.pid;')
        text = text.replace('access_log /var/log/nginx/access.log;', 'access_log off;')
        text = text.replace('error_log /var/log/nginx/error.log;', f'error_log {root}/main-error.log;')
        text = text.replace('/etc/sandbox-kit/tls/fullchain.pem', str(root / 'cert.pem'))
        text = text.replace('/etc/sandbox-kit/tls/privkey.pem', str(root / 'key.pem'))
        allocated = {self.port, self.upstream.server_port}
        for old in (9000, 443, 8443, 5432, 61616, 6443, 9345):
            while True:
                with socket.socket() as listener:
                    listener.bind(('127.0.0.1', 0))
                    new = listener.getsockname()[1]
                if new not in allocated:
                    allocated.add(new)
                    break
            text = text.replace(f'listen 10.0.3.10:{old}', f'listen 127.0.0.1:{new}')
        path = root / 'main.conf'
        path.write_text(text)
        result = subprocess.run(['nginx', '-t', '-p', str(root), '-c', str(path)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_composed_hackathon_configuration_passes_nginx_syntax_check(self):
        import profile_host
        root = Path(self.temp.name)
        domain = 'hackathon-small.sandbox.example.org'
        config = {'account': '111122223333', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17,
                  'private_ip': '10.0.3.10', 'environment': 'hackathon-small', 'domain': domain, 'kind': 'mosip',
                  'node_ips': ['10.0.3.11'], 'control_ips': ['10.0.3.11'],
                  'public_hosts': ['api.' + domain, 'iam.' + domain], 'public_applications': ['register-id']}
        text = profile_host.nginx_configuration(config).replace('user www-data;', '')
        if not Path('/usr/lib/nginx/modules/ngx_stream_module.so').exists():
            text = text.replace('load_module /usr/lib/nginx/modules/ngx_stream_module.so;', '')
        text = text.replace('pid /run/nginx.pid;', f'pid {root}/hackathon.pid;')
        text = text.replace('access_log /var/log/nginx/access.log;', 'access_log off;')
        text = text.replace('error_log /var/log/nginx/error.log;', f'error_log {root}/hackathon-error.log;')
        text = text.replace('/etc/sandbox-kit/tls/fullchain.pem', str(root / 'cert.pem'))
        text = text.replace('/etc/sandbox-kit/tls/privkey.pem', str(root / 'key.pem'))
        for index, port in enumerate((9000, 443, 8443, 5432, 61616, 6443, 9345)):
            text = text.replace(f'listen 10.0.3.10:{port}', f'listen 127.0.0.1:{21000 + index}')
        path = root / 'hackathon.conf'
        path.write_text(text)
        result = subprocess.run(['nginx', '-t', '-p', str(root), '-c', str(path)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_resident_login_and_assets_are_routed(self):
        reg, iam = 'register.env.example.org', 'iam.env.example.org'
        for host, path, method in [(reg, '/', 'GET'), (reg, '/models/model.json', 'GET'), (reg, '/keycloak-face/register-id-face.js', 'GET'),
                                   (reg, '/api/enroll', 'POST'), (reg, '/api/login/start', 'GET'),
                                   (reg, '/login?notice=failed', 'GET'), (reg, '/api/me', 'GET'), (reg, '/api/prove/lookup', 'POST'),
                                   (iam, '/auth/realms/register-id/protocol/openid-connect/auth?client_id=register-id', 'GET'),
                                   (iam, '/auth/realms/register-id/protocol/openid-connect/logout?post_logout_redirect_uri=x', 'GET'),
                                   (iam, '/auth/realms/register-id/login-actions/restart?client_id=register-id', 'GET'),
                                   (iam, '/auth/realms/register-id/login-actions/authenticate?session_code=x', 'POST'),
                                   (iam, '/auth/resources/a/login/theme.css', 'GET')]:
            with self.subTest(host=host, path=path):
                self.assertEqual(self.request(host, host, path, method), 204)
                self.assertEqual(self.last[1]['Host'], host)

    def test_staff_and_desk_routes_are_routed(self):
        reg = 'register.env.example.org'
        for path, method in [('/staff', 'GET'), ('/desk', 'GET'), ('/admin', 'GET'), ('/api/desk/login/start', 'GET'),
                             ('/api/desk/login/callback?code=x', 'GET'), ('/api/desk/session', 'GET'), ('/api/desk/logout', 'POST'),
                             ('/api/staff', 'GET'), ('/api/staff', 'POST'), ('/api/citizens', 'GET'), ('/api/checks', 'GET'),
                             ('/api/reports', 'GET'), ('/api/audit', 'GET'), ('/api/citizens/a1-b', 'GET'),
                             ('/api/citizens/a1/checks', 'GET'), ('/api/citizens/a1/lock', 'POST'),
                             ('/api/citizens/a1/login-disabled', 'POST'), ('/api/citizens/a1/demographics', 'POST'),
                             ('/api/citizens/a1/delete-face', 'POST'), ('/api/staff/a1/role', 'POST'),
                             ('/api/staff/a1', 'DELETE'), ('/api/reports/a_1/open', 'POST'), ('/api/reports/a_1/checked', 'POST')]:
            with self.subTest(path=path, method=method):
                self.assertEqual(self.request(reg, reg, path, method), 204)

    def test_logout_and_restart_are_strictly_get_only(self):
        iam = 'iam.env.example.org'
        for path in ('/auth/realms/register-id/protocol/openid-connect/logout',
                     '/auth/realms/register-id/login-actions/restart'):
            with self.subTest(path=path):
                self.assertEqual(self.request(iam, iam, path + '?client_id=register-id', 'GET'), 204)
                for method in ('HEAD', 'POST', 'OPTIONS'):
                    self.assertIn(self.request(iam, iam, path, method), (403, 405))
                self.assertEqual(self.request('register.env.example.org', 'register.env.example.org', path), 404)

    def test_operator_and_alternate_routes_are_denied(self):
        reg, iam = 'register.env.example.org', 'iam.env.example.org'
        blocked = '/api/login/face/target'
        for host, path, method in [(reg, '/api/login/code/redeem', 'POST'), (reg, blocked, 'POST'),
                                   (reg, '/api/login/face', 'GET'), (reg, '/api/prove/lookup', 'GET'),
                                   (reg, '/api/staff', 'DELETE'), (reg, '/api/staff/a1', 'GET'), (reg, '/api/staff/a1/role/x', 'POST'),
                                   (reg, '/api/citizens', 'POST'), (reg, '/api/citizens/a1/delete-face', 'GET'),
                                   (reg, '/api/citizens/a1/other', 'POST'), (reg, '/api/audit', 'POST'),
                                   (reg, '/api/desk/logout', 'GET'), (reg, '/api/desk/other', 'GET'),
                                   (reg, '/api/enroll/../login/face/target', 'POST'), (reg, '/api/login/face/%74arget', 'POST'),
                                   (iam, '/auth/admin/', 'GET'), (iam, '/auth/realms/master/', 'GET'),
                                   (iam, '/auth/realms/mosip/login-actions/registration', 'GET'),
                                   (iam, '/auth/realms/mosip/account/', 'GET'), (iam, '/auth/realms/register-id/account/', 'GET'),
                                   (iam, '/auth/realms/register-id/protocol/openid-connect/logout', 'POST'),
                                   (iam, '/auth/realms/register-id/login-actions/restart', 'POST'),
                                   (iam, '/auth/realms/register-id/protocol/openid-connect/logout/extra', 'GET'),
                                   (iam, '/auth/realms/register-id/login-actions/restart/extra', 'GET'),
                                   (iam, '/auth/realms/mosip/protocol/openid-connect/logout', 'GET'),
                                   (iam, '/auth/realms/mosip/login-actions/restart', 'GET'),
                                   (iam, '/auth/realms/mosip/protocol/openid-connect/auth?client_id=register-id', 'GET'), (reg, '/api/enroll', 'GET'),
                                   (reg, '/login/face', 'GET'), (reg, '/api/login/face', 'POST'), (reg, '/api/me', 'POST')]:
            with self.subTest(host=host, path=path):
                self.assertIn(self.request(host, host, path, method), (400, 403, 404, 405))
        self.assertIn(self.request(reg, 'kibana.env.example.org', '/'), (400, 421))
        self.assertEqual(self.request(reg, iam, '/auth/admin/'), 421)
        with self.assertRaises(ssl.SSLError):
            self.request('kibana.env.example.org', reg, '/')

    def test_forged_forwarding_headers_do_not_reach_upstream(self):
        host = 'register.env.example.org'
        headers = ('X-Forwarded-Host: admin.env.example.org\r\nX-Forwarded-For: 9.9.9.9\r\n'
                   'Forwarded: host=admin.env.example.org\r\nX-Original-URL: /api/staff\r\n'
                   'X-Original-URI: /api/staff\r\nX-Forwarded-Prefix: /auth/admin\r\n')
        self.assertEqual(self.request(host, host, '/api/login/start', headers=headers), 204)
        forwarded = self.last[1]
        self.assertEqual(forwarded['X-Forwarded-Host'], host)
        self.assertEqual(forwarded['X-Forwarded-For'], '127.0.0.1')
        self.assertNotIn('Forwarded', forwarded)
        self.assertNotIn('X-Original-URL', forwarded)
        self.assertNotIn('X-Original-URI', forwarded)
        self.assertNotIn('X-Forwarded-Prefix', forwarded)


if __name__ == '__main__':
    unittest.main()

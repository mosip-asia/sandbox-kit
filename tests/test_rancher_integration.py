"""Exercise the unchanged pinned API recipe with private diagnostics and retained keys."""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from rancher_integration import reconcile, SAML, HOST


class Response:
    status_code = 200
    text = '<EntityDescriptor>fixture</EntityDescriptor>'
    def __init__(self, data): self.data = data
    def json(self): return self.data
    def raise_for_status(self): pass


class HTTP:
    def __init__(self, retain=True): self.saved = {}; self.writes = []; self.retain = retain
    def get(self, url, **kwargs):
        if url.endswith('/users'): return Response([{'id': 'fixture-admin'}])
        if url.endswith('/clients'): return Response([{'id': 'fixture-client'}])
        if url.endswith('/protocol-mappers/models'): return Response([{'name': SAML[key]} for key in ['uid_field','groups_field','username_field','display_name_field']])
        if url.endswith('/descriptor'): return Response({})
        if url.endswith('/keycloak'): return Response(self.saved if self.retain else {})
        raise AssertionError('Unexpected request')
    def post(self, url, **kwargs):
        self.writes.append(('post', url))
        if url.endswith('/token'): return Response({'access_token': 'fixture-not-a-token'})
        raise AssertionError('Reapply must not recreate existing client/mappers')
    def put(self, url, **kwargs):
        self.writes.append(('put', url))
        if url.endswith('/keycloak'): self.saved = kwargs['json']
        return Response({})


class RancherIntegration(unittest.TestCase):
    def run_fixture(self, folder, http):
        root = Path(folder); key = root/'signing.key'; cert = root/'signing.crt'
        key.write_text('-----BEGIN PRIVATE KEY-----\nfixture-only\n-----END PRIVATE KEY-----\n'); cert.write_text('-----BEGIN CERTIFICATE-----\nfixture-only\n-----END CERTIFICATE-----\n')
        key.chmod(0o600); cert.chmod(0o600)
        configuration = {'keycloak_admin_user':'admin','keycloak_admin_password':'fixture-'*8,'admin_email':'fixture@example.invalid','admin_firstname':'Fixture','rancher_token':'fixture-not-a-token'}
        return reconcile(http, configuration, key, cert, root/'work')

    def test_actual_upstream_recipe_retains_key_and_keeps_logs_private(self):
        with tempfile.TemporaryDirectory() as folder:
            http = HTTP(); public = io.StringIO()
            with contextlib.redirect_stdout(public): result = self.run_fixture(folder, http)
            self.assertTrue(result['saml_configuration_verified']); self.assertFalse(result['browser_sso_accepted'])
            self.assertEqual(public.getvalue(), '')
            self.assertEqual(http.saved['spKey'], (Path(folder)/'signing.key').read_text())
            self.assertEqual(http.saved['rancherApiHost'], HOST)
            self.assertEqual((Path(folder)/'work/integration.log').stat().st_mode & 0o077, 0)
            self.assertEqual((Path(folder)/'work/saml-descriptor.xml').stat().st_mode & 0o077, 0)
            self.assertEqual(len(http.writes), 3)  # login, explicit admin metadata, SAML reconcile

    def test_successful_write_without_persisted_configuration_is_denied(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(RuntimeError): self.run_fixture(folder, HTTP(retain=False))


if __name__ == '__main__': unittest.main()

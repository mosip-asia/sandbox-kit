"""The Rancher stage's admin identity: what the chain writes is what the Rancher integration binds.

Regression for run 45022491090 (sandboxkit): `ranch_apply` failed with "Explicit retained admin identity required". The Rancher stage binds
`credentials/main.json` as its admin identity, and `rancher_integration.bind_runtime_configuration` accepts exactly four fields
(`keycloak_admin_user`, `keycloak_admin_password`, `admin_email`, `admin_firstname`). The operator-era retained file had all four; the
chain's credential generator keeps only the password in `main_generated`, and `input_files` wrote that one-field object as `main.json`.

REAL: runner_credentials.generate (its three chart-dependent helpers stubbed), reference_review_runner.input_files and admin_identity,
rancher_integration.bind_runtime_configuration with the real command runner's guard and deadline, read_bound. SIMULATED: the token file
(a placeholder with the required shape). Not proven: the Keycloak and Rancher calls that follow, which need the live clusters."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import kit_environments as ke
import reference_review_runner as rrr
import reference_runtime
import rancher_integration as ri
import runner_credentials as rc
from test_reference_review_runner import CAPTCHA, CONTRACT, SAML, SSH, TLS

ENV = ke.reference_identity()['id']
DOMAIN = ke.environment(ENV, ke.load())['domain']
TOKEN = b'token-abcdefghij:secret-0123456789abcdef\n'


class Case(unittest.TestCase):
    def setUp(self):
        for patch in (mock.patch.object(rc, 'conf_secret_contracts', return_value={}), mock.patch.object(rc, 'validate_conf_secrets'),
                      mock.patch.object(rc, '_client_names', return_value=['client-a'])):
            patch.start()
            self.addCleanup(patch.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        guard = mock.patch.dict(os.environ, {'KIT_OPERATION_GUARD': 'environment/' + ENV})
        guard.start()
        self.addCleanup(guard.stop)
        self.bundle, _ = rc.generate_and_retain(self.Store(), {}, '/nonexistent')

    class Store:
        def __init__(self):
            self.objects = {}

        def create_or_read(self, name, value):
            self.objects.setdefault(name, value)
            return self.objects[name], 'v1'

    def commands(self):
        deadline = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=2)).isoformat()
        return reference_runtime.Commands(self.root / 'work', deadline, ENV)

    def bind(self, identity_bytes):
        folder = self.root / 'private'
        folder.mkdir(mode=0o700, exist_ok=True)
        identity, token = folder / 'main.json', folder / 'rancher-api.token'
        for path, raw in ((identity, identity_bytes), (token, TOKEN)):
            path.write_bytes(raw)
            path.chmod(0o600)
        return ri.bind_runtime_configuration(self.commands(), identity, hashlib.sha256(identity_bytes).hexdigest(), token, hashlib.sha256(TOKEN).hexdigest())

    def chain_main_json(self, identity=None):
        files = rrr.input_files(self.bundle, SAML, CAPTCHA, SSH, TLS, CONTRACT, identity or rrr.admin_identity(DOMAIN))
        return files['credentials/main.json']


class AdminIdentity(Case):
    def test_the_one_field_file_the_chain_used_to_write_is_refused_by_the_real_integration_exactly_as_the_live_run_was(self):
        old = (json.dumps(self.bundle['main_generated'], sort_keys=True, indent=2) + '\n').encode()
        self.assertEqual(set(json.loads(old)), {'keycloak_admin_password'})
        with self.assertRaisesRegex(ValueError, 'Explicit retained admin identity required'):
            self.bind(old)

    def test_the_file_the_chain_writes_now_is_accepted_and_carries_the_generated_password(self):
        configuration = self.bind(self.chain_main_json())
        self.assertEqual(set(configuration), {'keycloak_admin_user', 'keycloak_admin_password', 'admin_email', 'admin_firstname', 'rancher_token'})
        self.assertEqual(configuration['keycloak_admin_password'], self.bundle['observation']['keycloak_admin_password'])
        self.assertEqual(configuration['keycloak_admin_user'], 'admin')

    def test_the_identity_names_no_person_only_the_environments_own_domain(self):
        identity = rrr.admin_identity('prod.example.org')
        self.assertEqual(identity, {'keycloak_admin_user': 'admin', 'admin_firstname': 'admin', 'admin_email': 'admin@prod.example.org'})
        owner = ke.load()
        for value in identity.values():
            self.assertNotIn(owner['github']['repository'].split('/')[0], value)
        self.assertTrue(rrr.admin_identity(DOMAIN)['admin_email'].endswith('@' + DOMAIN))

    def test_the_generated_bundle_is_unchanged_so_credentials_retained_by_earlier_generations_still_load(self):
        self.assertEqual(set(self.bundle['main_generated']), {'keycloak_admin_password'})
        rc._validate_bundle(self.bundle, {'charts': [], 'foundation_artifacts': []}, Path(tempfile.gettempdir()))

    def test_a_password_that_is_not_the_generated_one_cannot_reach_the_file(self):
        raw = self.chain_main_json({**rrr.admin_identity(DOMAIN), 'keycloak_admin_password': 'injected' * 6})
        self.assertEqual(json.loads(raw)['keycloak_admin_password'], self.bundle['main_generated']['keycloak_admin_password'])

    def test_a_malformed_identity_is_still_refused_by_the_real_integration(self):
        base = json.loads(self.chain_main_json())
        cases = {'extra field': {**base, 'extra': 'x'}, 'missing email': {k: v for k, v in base.items() if k != 'admin_email'},
                 'email without @': {**base, 'admin_email': 'admin'}, 'short password': {**base, 'keycloak_admin_password': 'short'},
                 'blank user': {**base, 'keycloak_admin_user': ' '}}
        for label, document in cases.items():
            with self.subTest(label):
                self.setUp()
                with self.assertRaisesRegex(ValueError, 'Explicit retained admin identity required'):
                    self.bind((json.dumps(document) + '\n').encode())

    def test_the_failure_never_prints_the_password(self):
        old = (json.dumps(self.bundle['main_generated']) + '\n').encode()
        with self.assertRaises(ValueError) as caught:
            self.bind(old)
        self.assertNotIn(self.bundle['main_generated']['keycloak_admin_password'], str(caught.exception))


if __name__ == '__main__':
    unittest.main()

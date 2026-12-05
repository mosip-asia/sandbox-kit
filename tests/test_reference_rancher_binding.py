"""A newly deployed Rancher token must be a protected, guarded runtime handoff."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from rancher_integration import bind_runtime_configuration


class RuntimeBinding(unittest.TestCase):
    def test_new_runtime_token_binds_identity_and_changed_or_expired_inputs_reject(self):
        now=datetime.datetime.now(datetime.timezone.utc)
        commands=types.SimpleNamespace(environment=REFERENCE,now=lambda:now,expiry=now+datetime.timedelta(hours=1))
        with tempfile.TemporaryDirectory() as directory:
            identity=Path(directory).resolve()/'identity';token=identity.with_name('token')
            identity.write_text(json.dumps({'keycloak_admin_user':'fixture-admin','keycloak_admin_password':'x'*48,
                                            'admin_email':'fixture@example.test','admin_firstname':'Fixture'}))
            token.write_text('token-fixture:protected-fixture-value')
            identity.chmod(0o600);token.chmod(0o600)
            hashes=[hashlib.sha256(p.read_bytes()).hexdigest() for p in [identity,token]]
            with patch.dict(os.environ,KIT_OPERATION_GUARD='environment/' + REFERENCE):
                result=bind_runtime_configuration(commands,identity,hashes[0],token,hashes[1])
                self.assertEqual(result['rancher_token'],token.read_text())
                commands.expiry=now
                with self.assertRaises(ValueError):bind_runtime_configuration(commands,identity,hashes[0],token,hashes[1])
                commands.expiry=now+datetime.timedelta(hours=1);token.write_text('changed')
                with self.assertRaises(ValueError):bind_runtime_configuration(commands,identity,hashes[0],token,hashes[1])
            with patch.dict(os.environ,KIT_OPERATION_GUARD='environment/other'):
                with self.assertRaises(ValueError):bind_runtime_configuration(commands,identity,hashes[0],token,hashes[1])


if __name__=='__main__':unittest.main()

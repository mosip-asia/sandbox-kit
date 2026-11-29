"""Authentication smoke must reject cross-origin credential paths and wrong tokens."""
import base64
import json
from pathlib import Path
import sys
import types
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts/operations'))
from reference_login import Forms, checked_url, token_claims, MAIN_IAM, OBS_IAM

class LoginBounds(unittest.TestCase):
    def test_credentials_cannot_leave_reviewed_https_origins(self):
        self.assertEqual(checked_url(OBS_IAM+'/auth/realms/master/login-actions/authenticate?session_code=private'),OBS_IAM+'/auth/realms/master/login-actions/authenticate?session_code=private')
        for url in ['http://iam.sandboxkit.sandbox.fixture.invalid/','https://evil.example/','https://user:password@iam.sandboxkit.sandbox.fixture.invalid/']:
            with self.assertRaises(ValueError):checked_url(url)
    def test_form_retains_encoded_hidden_input_without_executing_html(self):
        form=Forms('<form action="/acs"><input name="SAMLResponse" value="A&amp;B"><input name="RelayState" value="opaque"></form>').forms[0]
        self.assertEqual(form['inputs'],{'SAMLResponse':'A&B','RelayState':'opaque'})
    def test_duplicate_form_inputs_are_rejected(self):
        with self.assertRaises(ValueError):Forms('<form><input name="password"><input name="password"></form>')
    def token(self,issuer,client):
        claims={'iss':issuer,'azp':client,'sub':'actual-user'};body=base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')
        return types.SimpleNamespace(status_code=200,json=lambda:{'access_token':'header.'+body+'.signature','expires_in':60})
    def test_token_must_identify_the_requested_issuer_and_client(self):
        issuer=MAIN_IAM+'/auth/realms/mosip'
        self.assertEqual(token_claims(self.token(issuer,'mosip-admin-client'),issuer,'mosip-admin-client')['sub'],'actual-user')
        for response in [self.token(OBS_IAM+'/auth/realms/master','mosip-admin-client'),self.token(issuer,'another-client')]:
            with self.assertRaises(ValueError):token_claims(response,issuer,'mosip-admin-client')
    def test_success_status_without_access_token_is_not_login(self):
        with self.assertRaises(ValueError):token_claims(types.SimpleNamespace(status_code=200,json=lambda:{}),MAIN_IAM)

if __name__=='__main__':unittest.main()

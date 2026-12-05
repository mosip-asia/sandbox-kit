"""Actual IAM response projections, role assignments and origins must match source."""
import copy
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from reference_iam import IAMCollector, ORIGIN
from rancher_http import LockedHTTP


class IAM(unittest.TestCase):
    def setUp(self):
        self.contract = {'schema_version': 1, 'version': 'a' * 64, 'realms': {'mosip': {'enabled': True,
            'roles': ['DATA_READ'], 'client_scopes': ['individual_id'], 'clients': {'mosip-client': {
                'service_account_roles': ['DATA_READ'], 'mappers': [{'mapper_name': 'individual_id',
                'mapper_user_attribute': 'individual_id', 'token_claim_name': 'individual_id'}]}}}}}
        self.responses = {'realms/mosip': {'realm': 'mosip', 'enabled': True},
            'realms/mosip/roles?first=0&max=1000': [{'name': 'DATA_READ'}],
            'realms/mosip/client-scopes': [{'name': 'individual_id'}],
            'realms/mosip/clients?first=0&max=1000': [{'id': 'client-uuid', 'clientId': 'mosip-client'}],
            'realms/mosip/clients/client-uuid': {'id': 'client-uuid', 'clientId': 'mosip-client', 'enabled': True,
                'protocolMappers': [{'name': 'individual_id', 'config': {'user.attribute': 'individual_id', 'claim.name': 'individual_id'}}]},
            'realms/mosip/clients/client-uuid/service-account-user': {'id': 'service-user'},
            'realms/mosip/users/service-user/role-mappings/realm': [{'name': 'DATA_READ'}]}
        self.calls = []
    def get(self, url, **kwargs):
        self.calls.append(url)
        value = self.responses[url.removeprefix(ORIGIN + '/auth/admin/')]
        return types.SimpleNamespace(status_code=200, content=json.dumps(value).encode(), json=lambda: value)

    def test_expiring_token_is_refreshed_before_admin_read(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        commands = types.SimpleNamespace(environment=REFERENCE, now=lambda: now, expiry=now+datetime.timedelta(hours=1))
        def token(exp):
            payload = base64.urlsafe_b64encode(json.dumps({'exp': exp}).encode()).decode().rstrip('=')
            return 'header.'+payload+'.signature'
        with tempfile.TemporaryDirectory() as directory:
            old = Path(directory).resolve()/'old'; new = Path(directory).resolve()/'new'
            old.write_text(token(105)); new.write_text(token(160)); old.chmod(0o600); new.chmod(0o600)
            refresh = Mock(return_value=(new, hashlib.sha256(new.read_bytes()).hexdigest()))
            with patch.dict(os.environ, KIT_OPERATION_GUARD='environment/' + REFERENCE), patch('reference_iam.time.time', return_value=100):
                collector = IAMCollector(self, commands, old, hashlib.sha256(old.read_bytes()).hexdigest(), refresh)
                self.assertEqual(collector._get('realms/mosip')['realm'], 'mosip')
            refresh.assert_called_once()

    def test_unauthorized_read_refreshes_at_most_once(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        commands = types.SimpleNamespace(environment=REFERENCE, now=lambda: now, expiry=now+datetime.timedelta(hours=1))
        response = lambda status: types.SimpleNamespace(status_code=status, content=b'{}', headers={}, json=lambda: {'realm': 'mosip'})
        with tempfile.TemporaryDirectory() as directory:
            old = Path(directory).resolve()/'old'; new = Path(directory).resolve()/'new'
            old.write_text('old-token');new.write_text('new-token');old.chmod(0o600);new.chmod(0o600)
            for statuses, succeeds in [([401, 200], True), ([401, 401], False), ([403], False)]:
                http = types.SimpleNamespace(get=Mock(side_effect=[response(x) for x in statuses]))
                refresh = Mock(return_value=(new,hashlib.sha256(new.read_bytes()).hexdigest()))
                with self.subTest(statuses=statuses), patch.dict(os.environ, KIT_OPERATION_GUARD='environment/' + REFERENCE):
                    collector = IAMCollector(http, commands, old, hashlib.sha256(old.read_bytes()).hexdigest(), refresh)
                    if succeeds: self.assertEqual(collector._get('realms/mosip')['realm'], 'mosip')
                    else:
                        with self.assertRaises(RuntimeError): collector._get('realms/mosip')
                self.assertEqual(refresh.call_count, 1 if statuses[0] == 401 else 0)
    def test_collector_checks_source_roles_mappers_accounts_and_protected_token(self):
        now = datetime.datetime(2026, 10, 20, tzinfo=datetime.timezone.utc)
        commands = types.SimpleNamespace(environment=REFERENCE, now=lambda: now, expiry=now + datetime.timedelta(hours=1))
        with tempfile.TemporaryDirectory() as directory:
            token = Path(directory).resolve() / 'token'; token.write_bytes(b'protected-runtime-token'); token.chmod(0o600)
            with patch.dict(os.environ, KIT_OPERATION_GUARD='environment/' + REFERENCE):
                collector = IAMCollector(self, commands, token, hashlib.sha256(token.read_bytes()).hexdigest())
                result = json.loads(collector.verify(self.contract))
                self.assertFalse(result['functional_login_accepted'])
                self.assertNotIn('protected-runtime-token', json.dumps(result))
                good = copy.deepcopy(self.responses)
                for path, value in [('realms/mosip/roles?first=0&max=1000', []),
                                    ('realms/mosip/users/service-user/role-mappings/realm', []),
                                    ('realms/mosip/client-scopes', [])]:
                    self.responses = copy.deepcopy(good); self.responses[path] = value
                    with self.subTest(path=path), self.assertRaises(ValueError): collector.verify(self.contract)
                self.responses = copy.deepcopy(good)
                self.responses['realms/mosip/clients/client-uuid']['protocolMappers'][0]['config']['claim.name'] = 'wrong'
                with self.assertRaises(ValueError): collector.verify(self.contract)
                self.responses = good
                commands.expiry = now
                calls = len(self.calls)
                with self.assertRaises(ValueError): collector.verify(self.contract)
                self.assertEqual(calls, len(self.calls))
    def test_retained_secrets_and_client_settings_are_checked_without_disclosure(self):
        now=datetime.datetime(2026,10,20,tzinfo=datetime.timezone.utc)
        commands=types.SimpleNamespace(environment=REFERENCE,now=lambda:now,expiry=now+datetime.timedelta(hours=1))
        contract=copy.deepcopy(self.contract);contract['retained_secret_names']=['mosip_client_secret']
        config=contract['realms']['mosip']['clients']['mosip-client']
        config.update(secret_reference='mosip_client_secret',settings={'serviceAccountsEnabled':True,'redirectUris':['*']})
        full=self.responses['realms/mosip/clients/client-uuid'];full.update(serviceAccountsEnabled=True,redirectUris=['*'])
        secret='retained-fixture-client-value-'+'x'*32
        self.responses['realms/mosip/clients/client-uuid/client-secret']={'type':'secret','value':secret}
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve();token=root/'token';token.write_bytes(b'protected-token');token.chmod(0o600)
            credentials=root/'credentials';credentials.write_text(json.dumps({'keycloak_client_secrets':{'mosip_client_secret':secret}}));credentials.chmod(0o600)
            ref={'path':str(credentials),'sha256':hashlib.sha256(credentials.read_bytes()).hexdigest()}
            with patch.dict(os.environ,KIT_OPERATION_GUARD='environment/' + REFERENCE):
                collector=IAMCollector(self,commands,token,hashlib.sha256(token.read_bytes()).hexdigest())
                with self.assertRaises(ValueError):collector.verify(contract)
                result=collector.verify(contract,ref)
                self.assertNotIn(secret,result.decode());self.assertEqual(json.loads(result)['retained_client_secrets_verified'],1)
                self.responses['realms/mosip/clients/client-uuid/client-secret']['value']='rotated'
                with self.assertRaises(ValueError) as error:collector.verify(contract,ref)
                self.assertNotIn(secret,str(error.exception))
                self.responses['realms/mosip/clients/client-uuid/client-secret']['value']=secret
                config['forbidden_service_account_roles']=['FORBIDDEN']
                self.responses['realms/mosip/users/service-user/role-mappings/realm'].append({'name':'FORBIDDEN'})
                with self.assertRaises(ValueError):collector.verify(contract,ref)
                self.responses['realms/mosip/users/service-user/role-mappings/realm'].pop()
                full['serviceAccountsEnabled']=False
                with self.assertRaises(ValueError):collector.verify(contract,ref)
                full['serviceAccountsEnabled']=True;credentials.write_text('{}')
                with self.assertRaises(ValueError):collector.verify(contract,ref)

    def test_main_iam_origin_requires_explicit_opt_in_and_other_hosts_are_rejected(self):
        class Session:
            def request(self, *args, **kwargs): return types.SimpleNamespace(status_code=200, content=b'{}')
        requests = types.SimpleNamespace(Session=Session)
        with self.assertRaises(ValueError): LockedHTTP(requests).get(ORIGIN)
        LockedHTTP(requests, allowed_hosts={'iam.sandboxkit.sandbox.fixture.invalid'}).get(ORIGIN)
        with self.assertRaises(ValueError): LockedHTTP(requests, allowed_hosts={'unreviewed.invalid'})


if __name__ == '__main__': unittest.main()

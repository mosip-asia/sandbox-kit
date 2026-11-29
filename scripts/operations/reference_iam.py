"""Read actual Main IAM semantics through verified, bounded HTTPS requests.

A protected admin token is supplied at runtime; it is never embedded in contracts
or reports. This collector performs GET only. Database contents and functional
login/token issuance require separate acceptance evidence.
"""
import base64
import hashlib
import hmac
import json
import os
import time
from urllib.parse import quote

from reference_runtime import read_bound

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import reference_identity

ORIGIN = 'https://iam.' + reference_identity()['domain']


def _token_metadata(token):
    """Return non-secret claims useful for diagnosing an admin 401."""
    result = {'jwt_parts': len(token.split('.'))}
    try:
        parts = token.split('.')
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + '=' * (-len(parts[1]) % 4)))
        audience = claims.get('aud', [])
        if isinstance(audience, str): audience = [audience]
        realm_roles = claims.get('realm_access', {}).get('roles', [])
        resource = claims.get('resource_access', {})
        admin_roles = resource.get('admin-cli', {}).get('roles', [])
        result.update({
            'issuer': claims.get('iss') if isinstance(claims.get('iss'), str) else None,
            'audience': sorted(x for x in audience if isinstance(x, str)),
            'authorized_party': claims.get('azp') if isinstance(claims.get('azp'), str) else None,
            'realm_role_count': len(realm_roles) if isinstance(realm_roles, list) else None,
            'realm_has_admin': isinstance(realm_roles, list) and 'admin' in realm_roles,
            'resource_clients': sorted(x for x in resource if isinstance(x, str)),
            'admin_cli_roles': sorted(x for x in admin_roles if isinstance(x, str)),
        })
    except (ValueError, TypeError, IndexError, KeyError, json.JSONDecodeError):
        result['claims_parseable'] = False
    return result


class IAMCollector:
    def __init__(self, http, commands, token_path, token_sha256, refresh_token=None, origin=ORIGIN):
        self.http, self.commands, self.path, self.sha = http, commands, token_path, token_sha256
        self.refresh_token = refresh_token
        self.origin = origin

    def _token(self):
        token = read_bound(self.path, self.sha).decode().strip()
        if not token or any(c.isspace() for c in token):
            raise ValueError('Protected runtime IAM token required')
        return token

    def _refresh(self):
        if self.refresh_token is None:
            raise ValueError('IAM token refresh is unavailable')
        self.path, self.sha = self.refresh_token()
        return self._token()

    @staticmethod
    def _expires_soon(token):
        try:
            payload = token.split('.')[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
            exp = claims.get('exp')
            return type(exp) in (int, float) and exp <= time.time() + 10
        except (ValueError, TypeError, IndexError, KeyError, json.JSONDecodeError):
            return False

    def _get(self, path, allow_absent=False):
        if os.environ.get('KIT_OPERATION_GUARD') != 'environment/' + self.commands.environment or self.commands.now() >= self.commands.expiry:
            raise ValueError('IAM collection requires a live operation guard and deadline')
        token = self._token()
        if self.refresh_token is not None and self._expires_soon(token):
            token = self._refresh()
        response = self.http.get(self.origin + '/auth/admin/' + path, headers={'Authorization': 'Bearer ' + token})
        if response.status_code == 401 and self.refresh_token is not None:
            # Tokens can also be invalidated early. Refresh once; never loop or
            # interpret an authorization failure as permission to modify IAM.
            token = self._refresh()
            response = self.http.get(self.origin + '/auth/admin/' + path, headers={'Authorization': 'Bearer ' + token})
        if allow_absent and response.status_code == 404 and len(response.content) <= 2 * 1024 * 1024:
            return None
        if response.status_code != 200 or len(response.content) > 2 * 1024 * 1024:
            safe_headers = {
                key: response.headers.get(key)
                for key in ('Content-Type', 'Server', 'WWW-Authenticate')
                if response.headers.get(key)
            }
            raise RuntimeError('IAM collection failed with HTTP status %s, content length %s, safe headers %s, token metadata %s; no response/token content is exposed' %
                               (response.status_code, len(response.content), safe_headers, _token_metadata(token)))
        return response.json()

    def _list(self, path, field):
        value = self._get(path)
        if not isinstance(value, list) or len(value) >= 1000 or any(not isinstance(r, dict) or not isinstance(r.get(field), str) or not r[field] for r in value):
            raise ValueError('Complete bounded IAM list required')
        names = [r[field] for r in value]
        if len(set(names)) != len(names): raise ValueError('Duplicate IAM object identity')
        return {r[field]: r for r in value}

    def verify(self, contract, retained_credentials=None):
        if contract.get('schema_version') != 1 or not isinstance(contract.get('version'), str) or len(contract['version']) != 64 or not isinstance(contract.get('realms'), dict) or not contract['realms']:
            raise ValueError('Independent pinned IAM contract required')
        retained = None
        checked_secrets = 0
        if 'retained_secret_names' in contract:
            if not isinstance(retained_credentials,dict) or set(retained_credentials)!={'path','sha256'}:
                raise ValueError('Protected retained client credential binding required')
            def unique(pairs):
                result={}
                for k,v in pairs:
                    if k in result: raise ValueError('Duplicate retained credential key')
                    result[k]=v
                return result
            credentials=json.loads(read_bound(retained_credentials['path'],retained_credentials['sha256']),object_pairs_hook=unique)
            retained=credentials.get('keycloak_client_secrets')
            names=contract['retained_secret_names']
            if not isinstance(names,list) or not names or len(set(names))!=len(names) or not isinstance(retained,dict) or set(retained)!=set(names) or any(not isinstance(v,str) or len(v)<32 for v in retained.values()):
                raise ValueError('Complete retained Keycloak secret inventory required')
        summary = {}
        for realm, expected in sorted(contract['realms'].items()):
            root = 'realms/' + quote(realm, safe='')
            actual = self._get(root)
            if actual.get('realm') != realm or actual.get('enabled') is not expected['enabled']:
                raise ValueError('Actual IAM realm identity/enabled state differs')
            def contains(actual, expected):
                if isinstance(expected, dict):
                    return isinstance(actual, dict) and all(k in actual and contains(actual[k], v) for k, v in expected.items())
                return type(actual) is type(expected) and actual == expected
            if not contains(actual, expected.get('realm_settings', {})):
                raise ValueError('Actual IAM realm policy, theme or lifespan differs')
            roles = self._list(root + '/roles?first=0&max=1000', 'name')
            scopes = self._list(root + '/client-scopes', 'name')
            clients = self._list(root + '/clients?first=0&max=1000', 'clientId')
            if not set(expected['roles']).issubset(roles) or not set(expected['client_scopes']).issubset(scopes) or not set(expected['clients']).issubset(clients):
                raise ValueError('Declared IAM roles, scopes or clients are missing')
            for name, settings in expected.get('scope_settings', {}).items():
                if name not in scopes or not contains(scopes[name], settings):
                    raise ValueError('Actual client-scope protocol or attributes differ')
            for name, config in expected['clients'].items():
                client = clients[name]
                identifier = client.get('id')
                if not isinstance(identifier, str) or not identifier: raise ValueError('Actual client UUID required')
                full = self._get(root + '/clients/' + quote(identifier, safe=''))
                if full.get('id') != identifier or full.get('clientId') != name or full.get('enabled') is not True:
                    raise ValueError('Actual IAM client identity/enabled state differs')
                for setting, expected_setting in config.get('settings',{}).items():
                    value=full.get(setting)
                    if (value is not expected_setting if type(expected_setting) is bool else value!=expected_setting):
                        raise ValueError('Actual IAM client configuration differs from pinned initializer')
                if retained is not None:
                    reference=config.get('secret_reference')
                    if config.get('settings',{}).get('serviceAccountsEnabled') is True and reference is None:
                        raise ValueError('Confidential client lacks independent secret reference')
                    if reference is not None:
                        if reference not in retained: raise ValueError('Client secret reference is outside retained inventory')
                        observed=self._get(root + '/clients/' + quote(identifier,safe='') + '/client-secret')
                        if not isinstance(observed,dict) or observed.get('type')!='secret' or not isinstance(observed.get('value'),str) or not hmac.compare_digest(observed['value'].encode(),retained[reference].encode()):
                            raise ValueError('Actual IAM client secret differs from retained credential')
                        checked_secrets+=1
                observed_mappers = full.get('protocolMappers', [])
                if not isinstance(observed_mappers, list) or any(not isinstance(m, dict) or not isinstance(m.get('name'), str) for m in observed_mappers):
                    raise ValueError('Actual IAM mapper identities required')
                mappers = {m['name']: m for m in observed_mappers}
                if len(mappers) != len(observed_mappers): raise ValueError('Duplicate IAM mapper identity')
                for mapper in config['mappers']:
                    observed = mappers.get(mapper['mapper_name'], {}).get('config', {})
                    if observed.get('user.attribute') != mapper['mapper_user_attribute'] or observed.get('claim.name') != mapper['token_claim_name']:
                        raise ValueError('Actual IAM mapper attribute/claim differs')
                if config['service_account_roles'] or config.get('forbidden_service_account_roles') or config.get('settings', {}).get('serviceAccountsEnabled') is True:
                    user = self._get(root + '/clients/' + quote(identifier, safe='') + '/service-account-user')
                    if not isinstance(user.get('id'), str) or not user['id']: raise ValueError('Actual service-account UUID required')
                    assigned = self._list(root + '/users/' + quote(user['id'], safe='') + '/role-mappings/realm', 'name')
                    if not set(config['service_account_roles']).issubset(assigned) or set(config.get('forbidden_service_account_roles',[])).intersection(assigned):
                        raise ValueError('Declared service-account role presence or removal differs')
                if config.get('default_client_scopes'):
                    assigned = self._list(root + '/clients/' + quote(identifier, safe='') + '/default-client-scopes', 'name')
                    if not set(config['default_client_scopes']).issubset(assigned):
                        raise ValueError('Declared default client-scope assignment is missing')
                if config.get('service_account_client_roles'):
                    user = self._get(root + '/clients/' + quote(identifier, safe='') + '/service-account-user')
                    if not isinstance(user.get('id'), str) or not user['id']: raise ValueError('Actual service-account identity required')
                    for target, required in config['service_account_client_roles'].items():
                        target_id = clients.get(target, {}).get('id')
                        if not isinstance(target_id, str) or not target_id: raise ValueError('Required IAM client-role target missing')
                        assigned = self._list(root + '/users/' + quote(user['id'], safe='') + '/role-mappings/clients/' + quote(target_id, safe=''), 'name')
                        if not set(required).issubset(assigned): raise ValueError('Declared service-account client roles missing')
            summary[realm] = {'required_roles_verified': len(expected['roles']), 'required_clients_verified': len(expected['clients']),
                              'required_scopes_verified': len(expected['client_scopes'])}
        return json.dumps({'status': 'verified', 'applied_version': contract['version'],
            'contract_sha256': hashlib.sha256(json.dumps(contract, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
            'realms': summary, 'retained_client_secrets_verified':checked_secrets,
            'retained_credentials_bound':retained is not None, 'functional_login_accepted': False}, sort_keys=True).encode()

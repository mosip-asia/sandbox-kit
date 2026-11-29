"""Bounded real SAML and IAM logins over verified TLS; no credentials in reports.

Uses the pinned requests consumer. This exercises server-side authentication,
not browser rendering or a complete MOSIP business journey.
"""
import base64
from html.parser import HTMLParser
import json
from pathlib import Path
import sys
from urllib.parse import urljoin, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import reference_identity

REF = reference_identity()
RANCHER = 'https://' + REF['hosts']['rancher']
OBS_IAM = 'https://' + REF['hosts']['iam-observ']
MAIN_IAM = 'https://iam.' + REF['domain']
ORIGINS = {RANCHER, OBS_IAM, MAIN_IAM}


def checked_url(url):
    p = urlparse(url)
    if p.scheme != 'https' or p.username or p.password or p.port not in (None, 443) or p.scheme + '://' + p.netloc not in ORIGINS:
        raise ValueError('Login request left its reviewed TLS origins')
    return url


class Forms(HTMLParser):
    def __init__(self, html):
        super().__init__(); self.forms = []; self.current = None; self.feed(html)
    def handle_starttag(self, tag, attributes):
        a = dict(attributes)
        if tag == 'form':
            self.current = {'action': a.get('action', ''), 'inputs': {}}; self.forms.append(self.current)
        if tag == 'input' and self.current is not None and a.get('name'):
            if a['name'] in self.current['inputs']: raise ValueError('Duplicate login form input')
            self.current['inputs'][a['name']] = a.get('value', '')
    def handle_endtag(self, tag):
        if tag == 'form': self.current = None


def token_claims(response, expected_issuer, expected_client=None):
    if response.status_code != 200: raise RuntimeError('IAM authentication failed')
    data = response.json(); token = data.get('access_token', '')
    if not token or len(token.split('.')) != 3 or data.get('expires_in', 0) <= 0:
        raise ValueError('IAM did not issue a bounded access token')
    part = token.split('.')[1]
    claims = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
    if claims.get('iss') != expected_issuer or not claims.get('sub') or (expected_client and claims.get('azp') != expected_client):
        raise ValueError('Issued token identifies another realm or client')
    return claims


def verify_logins(http, observation_credentials, main_credentials, iam_contract, record=lambda row: None):
    session = type(http.session)(); session.trust_env = False
    def request(method, url, **kwargs):
        response = session.request(method, checked_url(url), verify=True, allow_redirects=False, timeout=30, **kwargs)
        record({'method': method, 'origin': urlparse(url).scheme + '://' + urlparse(url).netloc, 'path': urlparse(url).path, 'status': response.status_code})
        if len(response.content) > 2 * 1024 * 1024: raise ValueError('Oversized login response')
        return response
    def follow(response):
        for _ in range(10):
            if response.status_code not in (301, 302, 303, 307, 308): return response
            response = request('GET', urljoin(response.url, response.headers['Location']))
        raise RuntimeError('Login exceeded its redirect bound')
    try:
        response = request('GET', RANCHER + '/v3-public/authProviders')
        if response.status_code != 200: raise RuntimeError('Public Rancher providers unavailable')
        providers = [p for p in response.json().get('data', []) if p.get('id', '').lower() == 'keycloak']
        if len(providers) != 1: raise ValueError('Configured Keycloak SAML provider unavailable')
        login = providers[0].get('actions', {}).get('login')
        if not login: raise ValueError('Rancher SAML login action unavailable')
        response = request('POST', login, json={'finalRedirectUrl': RANCHER, 'responseType': 'json'})
        if response.status_code != 200: raise RuntimeError('Rancher SAML login initiation failed')
        page = follow(request('GET', response.json()['idpRedirectUrl']))
        forms = [f for f in Forms(page.text).forms if 'username' in f['inputs'] and 'password' in f['inputs']]
        if len(forms) != 1: raise RuntimeError('Expected Keycloak credential form unavailable')
        form = forms[0]; target = urljoin(page.url, form['action'])
        if not target.startswith(OBS_IAM + '/auth/realms/master/'): raise ValueError('SAML credentials targeted another realm')
        values = dict(form['inputs'], username='admin', password=observation_credentials['keycloak_admin_password'])
        page = follow(request('POST', target, data=values))
        forms = [f for f in Forms(page.text).forms if 'SAMLResponse' in f['inputs']]
        if len(forms) != 1: raise RuntimeError('Keycloak did not issue the SAML assertion')
        form = forms[0]; target = urljoin(page.url, form['action'])
        if target != RANCHER + '/v1-saml/keycloak/saml/acs': raise ValueError('SAML assertion targeted another consumer')
        follow(request('POST', target, data=form['inputs']))
        if not session.cookies.get('R_SESS'): raise RuntimeError('Rancher did not issue an SSO session')
        response = request('GET', RANCHER + '/v3/users?me=true')
        users = response.json().get('data', []) if response.status_code == 200 else []
        if len(users) != 1 or not any(p.startswith('keycloak_user://') for p in users[0].get('principalIds', [])):
            raise RuntimeError('Rancher session is not the authenticated Keycloak principal')
        response = request('POST', MAIN_IAM + '/auth/realms/master/protocol/openid-connect/token',
                           data={'grant_type':'password','client_id':'admin-cli','username':'admin',
                                 'password':main_credentials['keycloak_admin_password']})
        claims = token_claims(response, MAIN_IAM + '/auth/realms/master', 'admin-cli')
        if claims.get('preferred_username') != 'admin': raise ValueError('Main IAM authenticated another user')
        realm = request('GET', MAIN_IAM + '/auth/admin/realms/mosip',
                        headers={'Authorization': 'Bearer ' + response.json()['access_token']})
        if realm.status_code != 200 or realm.json().get('realm') != 'mosip':
            raise RuntimeError('Main admin token did not authorize the deployed MOSIP realm')
        checked = []
        for client, contract in iam_contract['realms']['mosip']['clients'].items():
            secret_name = contract['secret_reference']
            if not secret_name: continue
            secret = main_credentials['keycloak_client_secrets'][secret_name]
            response = request('POST', MAIN_IAM + '/auth/realms/mosip/protocol/openid-connect/token',
                               data={'grant_type':'client_credentials','client_id':client,'client_secret':secret})
            token_claims(response, MAIN_IAM + '/auth/realms/mosip', client); checked.append(client)
        if not checked: raise ValueError('No declared MOSIP client logins checked')
        return {'rancher_saml_login_verified': True, 'main_admin_login_verified': True,
                'mosip_client_logins_verified': sorted(checked), 'verified_tls': True,
                'browser_rendering_verified': False, 'full_mosip_journey_accepted': False}
    finally:
        session.close()

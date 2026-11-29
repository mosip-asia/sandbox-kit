"""Collect real Rancher API handoffs before the pinned Infra SAML/import adapter.

Uses the retained local-admin credential, verified TLS and six-hour API tokens.
No output is logged; the guarded caller retains returned material privately.
"""
import hashlib
import re
import time

from rancher_integration import HOST, REF

LABELS = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': REF['label']}


def checked(response, statuses=(200, 201)):
    if response.status_code not in statuses: raise RuntimeError('Rancher runtime handoff request failed')
    return response.json()


def collect(http, credentials, record=lambda label, value: None, existing_only=False):
    if set(credentials) != {'bootstrap_password', 'admin_password'} or any(not isinstance(v, str) or len(v) < 32 for v in credentials.values()) or len(set(credentials.values())) != 2:
        raise ValueError('Distinct retained bootstrap and final Rancher passwords required')
    login_url = HOST + '/v3-public/localProviders/local?action=login'
    def login(password):
        return http.post(login_url, json={'username': 'admin', 'password': password, 'responseType': 'json', 'ttl': 21600000})
    response = login(credentials['admin_password'])
    if response.status_code == 401:
        boot = checked(login(credentials['bootstrap_password']))
        changed = http.post(HOST + '/v3/users?action=changepassword',
            headers={'Authorization': 'Bearer ' + boot['token']},
            json={'currentPassword': credentials['bootstrap_password'], 'newPassword': credentials['admin_password']})
        if changed.status_code not in (200, 201, 204): raise RuntimeError('Rancher retained admin password setup failed')
        response = login(credentials['admin_password'])
    session = checked(response)['token']
    token = checked(http.post(HOST + '/v3/token', headers={'Authorization': 'Bearer ' + session},
        json={'type': 'token', 'description': REF['id'] + ' guarded integration', 'ttl': 21600000}))['token']
    if not isinstance(token, str) or token.count(':') != 1 or any(c.isspace() for c in token):
        raise ValueError('Rancher returned an invalid API token')
    headers = {'Authorization': 'Bearer ' + token}
    setting = checked(http.get(HOST + '/v3/settings/server-url', headers=headers))
    if setting.get('value') not in ('', None, HOST): raise ValueError('Rancher server URL belongs to another environment')
    if setting.get('value') != HOST:
        checked(http.put(HOST + '/v3/settings/server-url', headers=headers, json={'name': 'server-url', 'value': HOST}))
    rows = checked(http.get(HOST + '/v3/clusters?name=' + REF['id'], headers=headers))['data']
    if len(rows) > 1: raise ValueError('Ambiguous Rancher Main cluster identity')
    if rows:
        cluster = rows[0]
        if cluster.get('name') != REF['id'] or any(cluster.get('labels', {}).get(k) != v for k, v in LABELS.items()):
            raise ValueError('Existing Rancher cluster is not the Kit-owned Main registration')
    else:
        if existing_only: raise ValueError('Recovery cannot create a missing Rancher cluster')
        cluster = checked(http.post(HOST + '/v3/clusters', headers=headers,
            json={'type': 'cluster', 'name': REF['id'], 'labels': LABELS}))
    record('cluster', cluster)
    cluster_id = cluster['id']
    if not re.fullmatch(r'c-[a-z0-9-]{3,64}', cluster_id): raise ValueError('Invalid real Rancher cluster ID')
    url = HOST + '/v3/clusterregistrationtokens?clusterId=' + cluster_id
    # Rancher creates default-token for its cluster. Other tokens (including
    # system tokens) are normal; use the canonical registration, never create a competing one.
    registration = {}
    for attempt in range(30):
        rows = checked(http.get(url, headers=headers))['data']
        record('registration-poll-' + str(attempt), rows)
        selected = [r for r in rows if r.get('id') == cluster_id + ':default-token'
                    or (r.get('name') == 'default-token' and r.get('clusterId') == cluster_id)]
        if len(selected) > 1: raise ValueError('Duplicate canonical Rancher registration identity')
        if selected:
            registration = selected[0]
            if registration.get('manifestUrl'): break
        time.sleep(2)
    manifest_url = registration.get('manifestUrl', '')
    if not re.fullmatch(re.escape(HOST) + r'/v3/import/[A-Za-z0-9_-]+\.yaml', manifest_url):
        raise ValueError('Rancher import URL left its expected origin')
    response = http.get(manifest_url, headers=headers)
    if response.status_code != 200 or not response.content: raise RuntimeError('Rancher import manifest collection failed')
    return token, {'cluster_id': cluster_id, 'cluster_name': REF['id'], 'import_url': manifest_url,
                   'manifest_sha256': hashlib.sha256(response.content).hexdigest()}, response.content

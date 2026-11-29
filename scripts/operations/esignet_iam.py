"""Reviewed add-only IAM repair; never replay the shared realm initializer."""
import copy
import json
import os
from pathlib import Path
from urllib.parse import quote

from reference_iam import ORIGIN
from reference_runtime import digest, read_bound


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def pinned_contract(contract):
    expected = json.loads((Path(__file__).resolve().parents[2] /
        'terraform/upstream/infra-esignet/iam-contract.json').read_bytes())
    if contract != expected:
        raise ValueError('Only the source-pinned eSignet IAM contract can be repaired')
    return digest(canonical(contract))


def collect(collector, contract):
    """Snapshot existing identities/settings without requesting client secrets."""
    pinned_contract(contract)
    result = {}
    for realm, expected in sorted(contract['realms'].items()):
        root = 'realms/' + quote(realm, safe='')
        identity = collector._get(root)
        if identity.get('realm') != realm or identity.get('enabled') is not True or not identity.get('id'):
            raise ValueError('Retained IAM realm identity/enabled state differs')
        roles = collector._list(root+'/roles?first=0&max=1000', 'name')
        scopes = collector._list(root+'/client-scopes', 'name')
        clients = collector._list(root+'/clients?first=0&max=1000', 'clientId')
        if not set(expected['roles']).issubset(roles) or not set(expected['clients']).issubset(clients):
            raise ValueError('Missing IAM roles/clients require a different reviewed operation')
        for name, settings in expected['scope_settings'].items():
            if name in scopes and (scopes[name].get('protocol') != settings['protocol'] or
                    any(scopes[name].get('attributes', {}).get(k) != v for k, v in settings['attributes'].items())):
                raise ValueError('Existing IAM scope settings differ; add-only repair forbidden')
        actual_clients = {}
        for name, settings in sorted(expected['clients'].items()):
            identifier = clients[name].get('id')
            if not isinstance(identifier, str) or not identifier:
                raise ValueError('Retained client UUID required')
            base = root+'/clients/'+quote(identifier, safe='')
            full = collector._get(base)
            if (full.get('id') != identifier or full.get('clientId') != name or
                    full.get('enabled') is not True or full.get('serviceAccountsEnabled') is not True):
                raise ValueError('Retained client identity or service account differs')
            # Credentials are excluded. Default scopes are recorded separately by
            # name AND UUID, since this writer intentionally adds those bindings.
            full = {k: v for k, v in full.items()
                    if k not in ('secret', 'registrationAccessToken', 'defaultClientScopes')}
            user = collector._get(base+'/service-account-user')
            if not isinstance(user.get('id'), str) or not user['id']:
                raise ValueError('Retained service-account UUID required')
            assigned = collector._list(root+'/users/'+quote(user['id'], safe='')+'/role-mappings/realm', 'name')
            if not set(settings['service_account_roles']).issubset(assigned):
                raise ValueError('Missing service-account roles require a different reviewed operation')
            defaults = collector._list(base+'/default-client-scopes', 'name')
            actual_clients[name] = {'settings': full, 'service_account_id': user['id'],
                'roles': assigned, 'default_scopes': {k: v['id'] for k, v in defaults.items()}}
        result[realm] = {'id': identity['id'], 'realm': realm, 'enabled': True,
                         'roles': roles, 'scopes': scopes, 'clients': actual_clients}
    return result


def plan(snapshot, contract, environment):
    binding = pinned_contract(contract)
    actions = []
    for realm, expected in sorted(contract['realms'].items()):
        actual = snapshot[realm]
        for name in sorted(set(expected['client_scopes'])-set(actual['scopes'])):
            actions.append({'kind': 'create_scope', 'realm': realm, 'name': name,
                            'settings': expected['scope_settings'][name]})
        for client, settings in sorted(expected['clients'].items()):
            row = actual['clients'][client]
            for scope in sorted(set(settings['default_client_scopes'])-set(row['default_scopes'])):
                if scope not in actual['scopes']:
                    raise ValueError('New default bindings require an existing reviewed scope UUID')
                actions.append({'kind': 'add_default_scope', 'realm': realm, 'client': client,
                    'client_id': row['settings']['id'], 'scope': scope, 'scope_id': actual['scopes'][scope]['id']})
    return {'schema_version': 1, 'environment': environment, 'contract_sha256': binding,
            'before': snapshot, 'before_sha256': digest(canonical(snapshot)), 'actions': actions}


def verify_delta(before, after, action):
    """Reject changes to any retained snapshot field, including existing bindings."""
    remaining = copy.deepcopy(after)
    realm = remaining[action['realm']]
    if action['kind'] == 'create_scope':
        scope = realm['scopes'].pop(action['name'], None)
        if (not scope or not scope.get('id') or scope.get('name') != action['name'] or
                scope.get('protocol') != action['settings']['protocol'] or scope.get('protocolMappers') or
                scope.get('attributes') != action['settings']['attributes']):
            raise ValueError('New IAM scope differs from reviewed settings')
    else:
        scopes = realm['clients'][action['client']]['default_scopes']
        if scopes.pop(action['scope'], None) != action['scope_id']:
            raise ValueError('New default binding differs from reviewed UUID')
    if remaining != before:
        raise ValueError('Retained IAM identities/settings changed during repair')


def apply(collector, contract, reviewed, environment, allowed=False):
    if not allowed:
        raise ValueError('Explicit reviewed IAM apply permission required')
    if reviewed != plan(reviewed['before'], contract, environment):
        raise ValueError('IAM change plan was altered or belongs to another environment')
    current = collect(collector, contract)
    if current != reviewed['before']:
        raise ValueError('IAM state changed; prepare and review a fresh plan')
    journal = Path(collector.commands.work)/'esignet-iam-writes.jsonl'
    if journal.exists():
        raise ValueError('An IAM write journal already exists; inspect before further execution')
    def record(value):
        with open(journal, 'a', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
            stream.write(json.dumps(value, sort_keys=True)+'\n')
            stream.flush()
            os.fsync(stream.fileno())
    for index, action in enumerate(reviewed['actions']):
        if (os.environ.get('KIT_OPERATION_GUARD') != 'environment/'+environment or
                collector.commands.environment != environment or collector.commands.now() >= collector.commands.expiry):
            raise ValueError('IAM writes require the live environment guard and review deadline')
        # Recheck immediately before each write, including after a previous write.
        if collect(collector, contract) != current:
            raise ValueError('IAM state changed before write; a fresh review is required')
        token = read_bound(collector.path, collector.sha).decode().strip()
        if not token or any(c.isspace() for c in token):
            raise ValueError('Protected runtime IAM token required')
        headers = {'Authorization': 'Bearer '+token}
        base = getattr(collector, 'origin', ORIGIN)+'/auth/admin/realms/'+quote(action['realm'], safe='')  # The environment's own IAM origin.
        record({'step': index, 'action': action, 'status': 'started'})
        if action['kind'] == 'create_scope':
            response = collector.http.post(base+'/client-scopes', headers=headers,
                json=dict(action['settings'], name=action['name']))
            expected_status = 201
        else:
            response = collector.http.put(base+'/clients/'+quote(action['client_id'], safe='')+
                '/default-client-scopes/'+quote(action['scope_id'], safe=''), headers=headers)
            expected_status = 204
        if response.status_code != expected_status:
            raise RuntimeError('IAM write failed; inspect protected journal and replan, never blindly retry')
        after = collect(collector, contract)
        verify_delta(current, after, action)
        current = after
        record({'step': index, 'status': 'verified'})
    collector.verify(contract)
    return {'applied': bool(reviewed['actions']), 'iam_additions': len(reviewed['actions']),
            'terraform_applied': False, 'additional_vms': 0, 'runtime_accepted': False}

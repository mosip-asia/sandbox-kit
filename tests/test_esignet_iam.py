"""Exercise the real IAM collector and add-only writer against a bounded HTTP fake."""
import copy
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
from urllib.parse import unquote

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT/'scripts/operations'))
sys.path.insert(0, str(KIT/'scripts/implementation'))
from kit_environments import reference

REFERENCE = reference()['id']
from esignet_iam import apply, collect, plan
from esignet_operation import Operation, assert_phase_plan
from reference_iam import IAMCollector, ORIGIN

CONTRACT = json.loads((KIT/'terraform/upstream/infra-esignet/iam-contract.json').read_bytes())


class Response:
    def __init__(self, value=None, status=200):
        self.value, self.status_code = copy.deepcopy(value), status
        self.content = json.dumps(value).encode()
    def json(self): return copy.deepcopy(self.value)


class HTTP:
    def __init__(self):
        expected = CONTRACT['realms']['mosip']
        self.roles = {n: {'id': 'role-'+n, 'name': n} for n in expected['roles']}
        self.scopes = {n: dict(copy.deepcopy(settings), id='scope-'+n, name=n)
            for n, settings in expected['scope_settings'].items() if n != 'sending_binding_otp'}
        self.clients = {n: {'id': 'client-'+n, 'clientId': n, 'enabled': True,
            'serviceAccountsEnabled': True, 'protocol': 'openid-connect', 'protocolMappers': [],
            'attributes': {'retained': 'setting'}, 'secret': 'never-in-plan'} for n in expected['clients']}
        self.defaults = {n: list(v['default_client_scopes']) if n == 'mosip-pms-client' else []
            for n, v in expected['clients'].items()}
        self.writes, self.reads, self.fail_at, self.extra_mutation = [], [], None, False
    def get(self, url, **kwargs):
        self.reads.append(url)
        path = unquote(url.removeprefix(ORIGIN+'/auth/admin/realms/mosip'))
        if path == '': value = {'id': 'retained-realm', 'realm': 'mosip', 'enabled': True}
        elif path.startswith('/roles?'): value = list(self.roles.values())
        elif path == '/client-scopes': value = list(self.scopes.values())
        elif path.startswith('/clients?'): value = list(self.clients.values())
        elif path.startswith('/clients/client-'):
            rest = path[len('/clients/client-'):].split('/')
            name = rest[0]
            if len(rest) == 1: value = dict(self.clients[name], defaultClientScopes=self.defaults[name])
            elif rest[1] == 'service-account-user': value = {'id': 'user-'+name}
            elif rest[1] == 'default-client-scopes': value = [self.scopes[n] for n in self.defaults[name]]
            else: raise AssertionError(url)
        elif path.startswith('/users/user-') and path.endswith('/role-mappings/realm'):
            name = path[len('/users/user-'):].split('/')[0]
            value = [self.roles[n] for n in CONTRACT['realms']['mosip']['clients'][name]['service_account_roles']]
        else: raise AssertionError(url)
        return Response(value)
    def post(self, url, **kwargs):
        self.writes.append(('POST', url, kwargs.get('json')))
        if len(self.writes) == self.fail_at: return Response(status=500)
        assert url == ORIGIN+'/auth/admin/realms/mosip/client-scopes'
        body = kwargs['json']; self.scopes[body['name']] = dict(body, id='new-scope-id')
        if self.extra_mutation: self.clients['mosip-pms-client']['enabled'] = False
        return Response(status=201)
    def put(self, url, **kwargs):
        self.writes.append(('PUT', url, None))
        if len(self.writes) == self.fail_at: return Response(status=500)
        rest = url.split('/clients/client-')[1].split('/default-client-scopes/')
        name, scope_id = rest
        scope = next(n for n, row in self.scopes.items() if row['id'] == scope_id)
        self.defaults[name].append(scope)
        return Response(status=204)


class Repair(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name).resolve(); root.chmod(0o700)
        self.token = root/'token'; self.token.write_text('protected-token'); self.token.chmod(0o600)
        self.now = datetime.datetime.now(datetime.timezone.utc)
        self.commands = types.SimpleNamespace(environment=REFERENCE, work=root,
            now=lambda: self.now, expiry=self.now+datetime.timedelta(minutes=10))
        self.http = HTTP()
        self.collector = IAMCollector(self.http, self.commands, self.token,
            hashlib.sha256(self.token.read_bytes()).hexdigest())
        self.guard = patch.dict(os.environ, KIT_OPERATION_GUARD='environment/' + REFERENCE)
        self.guard.start(); self.addCleanup(self.guard.stop)
        self.before = collect(self.collector, CONTRACT)
        self.reviewed = plan(self.before, CONTRACT, REFERENCE)
    def run_apply(self, reviewed=None, allowed=True):
        return apply(self.collector, CONTRACT, reviewed or self.reviewed, REFERENCE, allowed=allowed)
    def test_exact_three_additions_preserve_every_retained_field(self):
        self.assertEqual(len(self.reviewed['actions']), 3)
        self.assertNotIn('never-in-plan', json.dumps(self.reviewed))
        result = self.run_apply()
        self.assertEqual(result['iam_additions'], 3)
        self.assertFalse(result['terraform_applied'])
        self.assertEqual([w[0] for w in self.http.writes], ['POST', 'PUT', 'PUT'])
        self.assertNotIn('client-secret', ' '.join(self.http.reads))
        self.assertEqual(plan(collect(self.collector, CONTRACT), CONTRACT, REFERENCE)['actions'], [])
        journal = self.commands.work/'esignet-iam-writes.jsonl'
        self.assertEqual(len(journal.read_text().splitlines()), 6)
        self.assertEqual(journal.stat().st_mode & 0o777, 0o600)
    def test_default_scope_representation_is_tracked_by_name_and_uuid(self):
        client = self.before['mosip']['clients']['mpartner-default-auth']
        self.assertNotIn('defaultClientScopes', client['settings'])
        self.run_apply()
        after = collect(self.collector, CONTRACT)['mosip']['clients']['mpartner-default-auth']
        self.assertEqual(after['settings'], client['settings'])
        self.assertEqual(after['default_scopes'], {n: self.http.scopes[n]['id']
            for n in ('add_oidc_client', 'update_oidc_client')})
    def test_explicit_permission_environment_and_plan_integrity(self):
        with self.assertRaises(ValueError): self.run_apply(allowed=False)
        for mutate in [lambda p: p.update(environment='foreign'),
                       lambda p: p['actions'][0].update(name='unreviewed-scope'),
                       lambda p: p['actions'][1].update(client_id='foreign'),
                       lambda p: p.update(before_sha256='0'*64),
                       lambda p: p['actions'].append({'kind': 'delete'})]:
            broken = copy.deepcopy(self.reviewed); mutate(broken)
            with self.assertRaises(ValueError): self.run_apply(broken)
        self.assertEqual(self.http.writes, [])
    def test_existing_role_scope_client_or_binding_drift_blocks_writes(self):
        changes = [lambda: self.http.roles.pop('PARTNER_ADMIN'),
            lambda: self.http.scopes['wallet_binding']['attributes'].update({'include.in.token.scope': 'false'}),
            lambda: self.http.clients['mosip-pms-client'].update(id='replacement'),
            lambda: self.http.defaults['mpartner-default-auth'].append('wallet_binding')]
        for mutate in changes:
            self.http = HTTP(); self.collector.http = self.http
            mutate()
            with self.assertRaises((ValueError, AssertionError)): self.run_apply()
            self.assertEqual(self.http.writes, [])
    def test_partial_failure_requires_fresh_plan_never_replays_old_snapshot(self):
        self.http.fail_at = 2
        with self.assertRaises(RuntimeError): self.run_apply()
        self.assertIn('sending_binding_otp', self.http.scopes)
        with self.assertRaises(ValueError): self.run_apply()
        self.assertEqual(len(self.http.writes), 2)
        remaining = plan(collect(self.collector, CONTRACT), CONTRACT, REFERENCE)
        self.assertEqual(len(remaining['actions']), 2)
        # A new reviewed operation has a distinct protected command ledger.
        work = self.commands.work/'next-operation'; work.mkdir(mode=0o700); self.commands.work = work
        self.http.fail_at = None
        self.assertEqual(self.run_apply(remaining)['iam_additions'], 2)
    def test_guard_expiry_and_token_tampering_block_writes(self):
        for mode in ('guard', 'expiry', 'token'):
            with self.subTest(mode=mode):
                with patch.dict(os.environ, KIT_OPERATION_GUARD='foreign' if mode == 'guard' else 'environment/' + REFERENCE):
                    self.commands.expiry = self.now if mode == 'expiry' else self.now+datetime.timedelta(minutes=10)
                    self.token.write_text('tampered' if mode == 'token' else 'protected-token')
                    with self.assertRaises(ValueError): self.run_apply()
        self.assertEqual(self.http.writes, [])
    def test_mutation_between_snapshot_and_write_is_rejected(self):
        original = self.http.get
        count = [0]
        def get(url, **kwargs):
            count[0] += 1
            value = original(url, **kwargs)
            if count[0] == 1: self.http.clients['mpartner-default-auth']['attributes']['drift'] = 'changed'
            return value
        self.http.get = get
        with self.assertRaises(ValueError): self.run_apply()
        self.assertEqual(self.http.writes, [])
    def test_postwrite_unrelated_mutation_stops_before_next_addition(self):
        self.http.extra_mutation = True
        with self.assertRaises(ValueError): self.run_apply()
        self.assertEqual(len(self.http.writes), 1)
    def test_source_contract_cannot_be_replaced_by_a_review_payload(self):
        contract = copy.deepcopy(CONTRACT); contract['realms']['mosip']['client_scopes'].append('foreign')
        with self.assertRaises(ValueError): collect(self.collector, contract)
        self.assertEqual(self.http.writes, [])
    def test_iam_phase_rejects_all_terraform_changes(self):
        assert_phase_plan({'resource_changes': []}, 'iam')
        with self.assertRaises(ValueError):
            assert_phase_plan({'resource_changes': [{'mode': 'managed', 'type': 'helm_release',
                'address': 'module.esignet[0].test', 'change': {'actions': ['create']}}]}, 'iam')
    def test_existing_dispatcher_calls_iam_writer_without_terraform_apply(self):
        operation = object.__new__(Operation)
        operation.phase = 'iam'; operation.commands = self.commands
        operation.config = {'baseline_contract': {'path': 'baseline', 'sha256': 'bound'}, 'lock': {}, 'iam_contract': CONTRACT,
                            'iam_change_plan': self.reviewed, 'iam_apply_allowed': True}
        operation.inspect = Mock(return_value={'execution_allowed': True})
        operation.read = Mock(); operation.obj = lambda value, **kw: value
        operation.iam_collector = lambda: self.collector
        operation.kube = Mock(); operation.plan = Mock()
        operation.plan.verify_binary.return_value = {'resource_changes': []}
        with patch('esignet_operation.ReleaseCollector'), patch('esignet_operation.assert_phase_inputs'):
            result = operation.run('deploy')
        self.assertEqual(result['iam_additions'], 3)
        operation.plan.apply.assert_not_called()
        with patch('esignet_operation.ReleaseCollector'), patch('esignet_operation.assert_phase_inputs'):
            with self.assertRaises(ValueError): operation.run('reapply')
        self.assertEqual(len(self.http.writes), 3)
    def test_verify_dispatcher_uses_get_only(self):
        self.run_apply(); self.http.writes.clear()
        operation = object.__new__(Operation); operation.phase = 'iam'
        operation.config = {'iam_contract': CONTRACT}; operation.obj = lambda value, **kw: value
        operation.iam_collector = lambda: self.collector
        report = operation.verify()
        self.assertEqual(report['status'], 'verified')
        self.assertEqual(self.http.writes, [])


if __name__ == '__main__': unittest.main()

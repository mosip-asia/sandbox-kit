"""Fresh eSignet compiler and phase reviews over a rebuilt environment. No AWS, cluster or Terraform."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT/'scripts/operations'), str(KIT/'scripts/implementation')]
import review_preparation as rp
import kit_environments as ke

REFERENCE = ke.reference()['id']

sha = lambda data: hashlib.sha256(data).hexdigest()
B, G = rp.BUNDLE, rp.GENERATED
OLD_UID, NEW_UID = '4cdc8ed8-6cb6-48d9-b502-17c1d9e3e976', '11111111-2222-3333-4444-555555555555'
OBS_OLD, OBS_NEW = 'e01ee493-246f-4e2f-8732-b20a30e0ceb8', '66666666-7777-8888-9999-000000000000'
LINEAGE = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'


def kubeconfig(ip):
    return ('server: https://%s:6443\n' % ip).encode()


def pg(ip, password):
    return ('[esignet_admin]\nhost=%s\nport=5433\nuser=postgres\npassword=%s\n' % (ip, password)).encode()


class Store:
    """Reviews by digest and run command outputs, like the S3 prefixes."""
    def __init__(self):
        self.reviews, self.runs = {}, {}

    def review(self, stage, files):
        raw = json.dumps({'environment': REFERENCE, 'kit_revision': 'old', 'expires_at': 'x', 'stages': {'mosip': stage}}).encode()
        digest = sha(raw)
        self.reviews[digest] = dict(files, **{'stage.json': raw})
        return digest

    def fetch(self, digest, name, target):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(self.reviews[digest][name])

    def run_fetch(self, run):
        def fetch(name, target):
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(self.runs[run][name])
        return fetch


def bound(files):
    return [{'path': B+n, 'sha256': sha(v), 'private': True} for n, v in sorted(files.items())]


class EsignetRebuild(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.bundle = Path(temp.name)
        self.store = Store()
        # Freshly deployed MOSIP stage review.
        self.mosip_files = {'mosip.tfvars.json': b'{"applications":{},"configuration":{}}', 'inputs/config-server.json': b'{"new":1}',
                            'main.kubeconfig': kubeconfig('10.0.3.129'), 'observ.kubeconfig': kubeconfig('10.0.3.108'),
                            'postgres-services.conf': pg('10.0.3.129', 'newAdminPassword1234'), 'tools/kubectl': b'kubectl',
                            'prepared.tfplan': b'plan'}
        self.mosip = self.store.review({'approved': True, 'capacity_apply_allowed': False, 'tfvars_path': B+'mosip.tfvars.json',
            'bound_files': bound(self.mosip_files), 'bootstrap': {'kubernetes': {'cluster_uids': {'main': NEW_UID, 'observ': OBS_NEW}}}}, self.mosip_files)
        # The November compiler review, with its retained capability.
        compiler_files = {'mosip.tfvars.json': b'{"old":1}', 'inputs/config-server.json': b'{"old":1}',
                          'bootstrap-inputs/retained-seed.json': b'{}', 'bootstrap-inputs/initialization-handoff.json': b'{}',
                          'bootstrap-inputs/credentials/main.json': b'{}'}
        for name, raw in compiler_files.items():
            (self.bundle/name).parent.mkdir(parents=True, exist_ok=True); (self.bundle/name).write_bytes(raw)
        self.compiler = {'environment': REFERENCE, 'kit_revision': 'new', 'expires_at': 'x', 'stages': {'mosip': {
            'approved': False, 'capacity_apply_allowed': False, 'bound_files': bound(compiler_files),
            'esignet_preparation': {'input_root': B+'bootstrap-inputs', 'baseline_tfvars': B+'mosip.tfvars.json', 'cache': B+'charts',
                                    'retained_seed': B+'bootstrap-inputs/retained-seed.json',
                                    'initialization_handoff': B+'bootstrap-inputs/initialization-handoff.json'}}}}

    def compiled(self):
        review = rp.esignet_compile(self.compiler, self.bundle, self.mosip, self.store.fetch)
        stage = review['stages']['mosip']
        self.assertEqual(set(stage['esignet_preparation']), {'input_root', 'baseline_tfvars', 'cache'})
        paths = {r['path']: r['sha256'] for r in stage['bound_files']}
        self.assertEqual(paths[B+'mosip.tfvars.json'], sha(self.mosip_files['mosip.tfvars.json']))
        self.assertEqual((self.bundle/'inputs/config-server.json').read_bytes(), b'{"new":1}')
        self.assertNotIn(B+'prepared.tfplan', paths)
        self.assertNotIn(B+'bootstrap-inputs/retained-seed.json', paths)
        self.assertEqual(stage['mosip_handoff']['cluster_uids'], {'main': NEW_UID, 'observ': OBS_NEW})
        self.assertFalse(stage['approved'])
        return review

    def test_compile_adopts_the_deployed_mosip_inputs_and_drops_the_retained_capability(self):
        self.compiled()

    def test_compile_retains_the_first_credentials_with_a_later_handoff(self):
        self.store.runs['7'] = {'esignet-initialization-handoff.json': b'{"status":"verified"}'}
        self.store.runs['5'] = {'esignet-inputs/credentials.json': b'{"seed":1}', 'esignet-inputs/extended-lock.json': b'{"lock":1}'}
        review = rp.esignet_compile(self.compiler, self.bundle, self.mosip+'x7x5', self.store.fetch, self.store.run_fetch)
        spec = review['stages']['mosip']['esignet_preparation']
        self.assertEqual(spec['retained_seed'], B+'bootstrap-inputs/retained-seed.json')
        self.assertEqual((self.bundle/'bootstrap-inputs/retained-seed.json').read_bytes(), b'{"seed":1}')
        self.assertEqual((self.bundle/'bootstrap-inputs/initialization-handoff.json').read_bytes(), b'{"status":"verified"}')
        self.assertEqual((self.bundle/'bootstrap-inputs/retained-lock.json').read_bytes(), b'{"lock":1}')

    def test_compile_rejects_a_non_mosip_source(self):
        other = self.store.review({'approved': True, 'capacity_apply_allowed': False, 'tfvars_path': B+'other.json', 'bound_files': []}, {})
        with self.assertRaises(ValueError):
            rp.esignet_compile(self.compiler, self.bundle, other, self.store.fetch)

    def phase(self, phase='bootstrap', extra=''):
        compiler = self.compiled()
        lock = b'{"new-lock":1}'
        tfvars = json.dumps({'esignet': {'lock_path': G+'extended-lock.json', 'stage': phase}}).encode()
        candidate = {'environment': REFERENCE, 'kit_revision': 'new', 'stages': {'mosip': {
            'approved': False, 'capacity_apply_allowed': False,
            'capability': {'name': 'esignet', 'phase': phase, 'lock': {'path': G+'extended-lock.json', 'sha256': sha(lock)},
                           'main_credentials': {'path': B+'bootstrap-inputs/credentials/main.json', 'sha256': sha(b'{}')}},
            'tfvars_path': G+phase+'.candidate.tfvars.json', 'tfvars_sha256': sha(tfvars),
            'bound_files': [{'path': G+'extended-lock.json', 'sha256': sha(lock), 'private': True},
                            {'path': G+phase+'.candidate.tfvars.json', 'sha256': sha(tfvars), 'private': True},
                            {'path': rp.SOURCE+'scripts/operations/old.py', 'sha256': 'stale', 'private': False}]}}}
        self.store.runs['11'] = {'esignet-inputs/'+phase+'.candidate-stage.json': json.dumps(candidate).encode(),
                                 'esignet-inputs/extended-lock.json': lock, 'esignet-inputs/'+phase+'.candidate.tfvars.json': tfvars}
        self.store.runs['12'] = {'foundation-inventory.json': b'{"hosts":"new"}'}
        old_lock = 'a60729cefd2f1e8c825cf1257c54de461f4335cb0882ab9092aa47a927ff57f5'
        template_files = {'main.kubeconfig': kubeconfig('10.0.3.201'), 'observ.kubeconfig': kubeconfig('10.0.3.77'),
                          'bootstrap-workload-contract.json': json.dumps({'cluster_uid': OLD_UID}).encode(),
                          'bootstrap-capacity-requirements.json': json.dumps({'lock_sha256': old_lock}).encode(),
                          'esignet-postgres-services.conf': pg('10.0.3.201', 'oldAdminPassword5678'),
                          'iam-http/record.json': b'{}', 'iam-http/a.whl': b'wheel'}
        rec = lambda n: {'path': B+n, 'sha256': sha(template_files[n])}
        template = self.store.review({'approved': True, 'capacity_apply_allowed': False, 'bound_files': bound(template_files), 'capability': {
            'name': 'esignet', 'phase': 'bootstrap', 'lock': {'path': B+'esignet/extended-lock.json', 'sha256': old_lock},
            'state_lineage': 'old', 'guard': {'clusters': {'main': {'kube_system_uid': OLD_UID}, 'observ': {'kube_system_uid': OBS_OLD}}},
            'workload_contract': rec('bootstrap-workload-contract.json'), 'capacity_requirements': rec('bootstrap-capacity-requirements.json'),
            'postgres': {'service_file': rec('esignet-postgres-services.conf'), 'admin_service': 'esignet_admin'},
            'http': {'record': rec('iam-http/record.json'), 'artifacts': B+'iam-http'},
            'iam_change_plan': {'path': B+'iam-change-plan.json', 'sha256': 'old'}, 'iam_apply_allowed': True}}, template_files)
        return rp.esignet_phase(compiler, self.bundle, '11x12x'+template+extra, self.store.run_fetch, self.store.fetch, LINEAGE)

    def test_phase_binds_compiled_inputs_and_rebinds_template_contracts(self):
        review = self.phase()
        stage = review['stages']['mosip']
        capability = stage['capability']
        self.assertNotIn('esignet_preparation', stage)
        self.assertEqual(capability['phase'], 'bootstrap')
        self.assertEqual(capability['lock']['path'], B+'esignet/extended-lock.json')
        self.assertEqual(capability['state_lineage'], LINEAGE)
        self.assertEqual(capability['guard']['clusters']['main']['kube_system_uid'], NEW_UID)
        self.assertNotIn('iam_change_plan', capability); self.assertNotIn('iam_apply_allowed', capability)
        self.assertEqual(json.loads((self.bundle/'bootstrap-workload-contract.json').read_bytes())['cluster_uid'], NEW_UID)
        self.assertEqual(json.loads((self.bundle/'bootstrap-capacity-requirements.json').read_bytes())['lock_sha256'], capability['lock']['sha256'])
        conf = (self.bundle/'esignet-postgres-services.conf').read_text()
        self.assertIn('host=10.0.3.129', conf); self.assertIn('newAdminPassword1234', conf); self.assertNotIn('oldAdmin', conf)
        self.assertEqual(json.loads((self.bundle/'mosip.tfvars.json').read_bytes())['esignet']['lock_path'], B+'esignet/extended-lock.json')
        paths = {r['path']: r['sha256'] for r in stage['bound_files']}
        for name in ('inventory.json', 'iam-http/a.whl', 'esignet/extended-lock.json', 'bootstrap-workload-contract.json'):
            self.assertEqual(paths[B+name], sha((self.bundle/name).read_bytes()), name)
        self.assertEqual(capability['workload_contract']['sha256'], paths[B+'bootstrap-workload-contract.json'])
        self.assertEqual(stage['tfvars_sha256'], paths[B+'mosip.tfvars.json'])
        self.assertNotIn(rp.SOURCE+'scripts/operations/old.py', paths)
        self.assertFalse(stage['approved'])

    def test_chained_compile_paths_relocate_into_the_bundle(self):
        self.assertEqual(rp.relocate({'p': '/home/runner/work/_temp/reference-logs/step02/commands/esignet-inputs/x.json'}), {'p': B+'esignet/x.json'})
        self.assertEqual(rp.relocate(G+'mosip/a.json'), B+'esignet/mosip/a.json')
        self.assertEqual(rp.relocate('/home/runner/work/_temp/reference-logs/other/x.json'), '/home/runner/work/_temp/reference-logs/other/x.json')

    def test_iam_binds_a_change_plan_from_its_inspection_run(self):
        self.store.runs['13'] = {'esignet-iam-change-plan.json': b'{"actions":[]}'}
        capability = self.phase('iam', 'x13xiam')['stages']['mosip']['capability']
        self.assertIs(capability['iam_apply_allowed'], True)
        self.assertEqual(capability['iam_change_plan']['sha256'], sha(b'{"actions":[]}'))

    def test_phase_requires_a_fresh_compiler_review_and_known_phase(self):
        with self.assertRaises(ValueError):
            rp.esignet_phase(self.compiler, self.bundle, '1x2x'+'0'*64, self.store.run_fetch, self.store.fetch, LINEAGE)
        with self.assertRaises(ValueError):
            self.phase('bootstrap', 'xunknown')


if __name__ == '__main__':
    unittest.main()


class CopyRefresh(unittest.TestCase):
    def row(self, address='module.esignet[0].module.shared_copies.kubernetes_secret_v1.target["keycloak"]', kind='kubernetes_secret_v1'):
        meta = {'name': 'keycloak', 'namespace': 'esignet', 'uid': 'u1', 'resource_version': '1', 'labels': {}}
        return {'mode': 'managed', 'type': kind, 'address': address, 'change': {'actions': ['update'],
                'before': {'metadata': [meta], 'data': {'admin-password': 'x'}, 'type': 'Opaque'},
                'after': {'metadata': [dict(meta)], 'data': None, 'type': 'Opaque'},
                'after_unknown': {'data': True}}}

    def test_only_same_identity_copies_with_reread_data_refresh(self):
        from esignet_lifecycle import copy_refresh, protect_retained
        self.assertTrue(copy_refresh(self.row()))
        protect_retained({'resource_changes': [self.row()]})
        changed = self.row(); changed['change']['after']['metadata'][0]['uid'] = 'u2'
        known = self.row(); known['change']['after']['data'] = {'admin-password': 'y'}; known['change']['after_unknown'] = {}
        own = self.row('module.esignet[0].kubernetes_secret_v1.redis')
        typed = self.row(); typed['change']['after']['type'] = 'kubernetes.io/tls'
        for row in (changed, known, own, typed):
            self.assertFalse(copy_refresh(row))
            with self.assertRaises(ValueError):
                protect_retained({'resource_changes': [row]})


class PlanExecutionRebind(unittest.TestCase):
    def test_a_replanned_review_binds_the_new_plan_files(self):
        from unittest.mock import patch
        import contextlib
        with tempfile.TemporaryDirectory() as folder:
            bundle, run = Path(folder)/'bundle', Path(folder)/'run'
            bundle.mkdir(); run.mkdir()
            plan_json = json.dumps({'resource_changes': []}).encode()
            stage = {'approved': False, 'capacity_apply_allowed': False, 'allowed_addresses': ['a'],
                     'capability': {'name': 'esignet', 'phase': 'partner', 'lock': {'path': B+'esignet/extended-lock.json', 'sha256': 'l'}},
                     'bound_files': [{'path': B+'prepared.tfplan', 'sha256': sha(b'old-plan'), 'private': True},
                                     {'path': B+'prepared-plan.json', 'sha256': sha(b'old-json'), 'private': True}],
                     'plan_sha256': sha(b'new-plan'), 'plan_json_sha256': sha(plan_json)}
            (run/'prepared.tfplan').write_bytes(b'new-plan'); (run/'prepared-plan.json').write_bytes(plan_json)
            (run/'proposed-stage.json').write_bytes(json.dumps({'environment': REFERENCE, 'kit_revision': 'r', 'expires_at': 'x', 'stages': {'mosip': stage}}).encode())
            fetch = lambda name, target: target.write_bytes((run/name).read_bytes())
            with patch('esignet_operation.assert_phase_plan'), patch('esignet_operation.assert_phase_inputs'), \
                    patch('esignet_operation.initializer_scope', lambda phase: contextlib.nullcontext()), patch('reference_runtime.assert_plan'):
                review = rp.plan_execution(bundle, 'r', fetch)
            rows = {r['path']: r['sha256'] for r in review['stages']['mosip']['bound_files']}
            self.assertEqual(rows[B+'prepared.tfplan'], sha(b'new-plan'))
            self.assertEqual(rows[B+'prepared-plan.json'], sha(plan_json))
            self.assertEqual(len(rows), 2)


class JourneyStateGeneration(unittest.TestCase):
    def test_state_is_kept_per_cluster_generation(self):
        import esignet_journey
        with tempfile.TemporaryDirectory() as folder:
            commands = type('C', (), {'work': Path(folder), 'environment': REFERENCE})()
            calls = []
            run = lambda argv, **kw: calls.append(argv) or type('R', (), {'returncode': 1, 'stderr': b'(NoSuchKey)'})()
            state = esignet_journey.State(commands, 'a'*64, run=run)
            self.assertEqual(state.load(), {})
            self.assertIn('environments/' + REFERENCE + '/journey/'+'a'*64+'/state.json', calls[0])
            with self.assertRaises(ValueError):
                esignet_journey.State(commands, None)

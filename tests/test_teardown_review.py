"""Environment teardown review recipes and complete-disposal guards. No AWS or Terraform execution."""
import datetime
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT/'scripts/operations'), str(KIT/'scripts/implementation')]
import review_preparation as rp
from esignet_lifecycle import protect_retained, protect_initializers, complete_disposal
from reference_runtime import assert_plan
import kit_environments as ke

CONFIG = ke.load()
REFERENCE = ke.reference(CONFIG)['id']
NAMES = ke.identifiers(REFERENCE, CONFIG)

sha = lambda data: hashlib.sha256(data).hexdigest()
NOW = datetime.datetime(2026, 11, 10, tzinfo=datetime.timezone.utc)


def row(address, actions, kind='helm_release', before=None):
    return {'mode': 'managed', 'address': address, 'type': kind, 'change': {'actions': actions, 'before': before or {}, 'after': None}}


ESIGNET_PVC = 'module.esignet[0].kubernetes_persistent_volume_claim_v1.signing'
INITIALIZER = 'module.esignet_initializers["partner"].module.release.helm_release.application'


class CompleteDisposalGuards(unittest.TestCase):
    def test_retained_esignet_storage_is_protected_except_in_complete_disposal(self):
        partial = {'resource_changes': [row(ESIGNET_PVC, ['delete'], 'kubernetes_persistent_volume_claim_v1'), row('x', ['update'])]}
        complete = {'resource_changes': [row(ESIGNET_PVC, ['delete'], 'kubernetes_persistent_volume_claim_v1'), row('x', ['delete'])]}
        for plan, disposal in ((partial, True), (complete, False)):
            with self.assertRaisesRegex(ValueError, 'permanent cleanup'):
                protect_retained(plan, disposal)
        protect_retained(complete, True)
        self.assertTrue(complete_disposal(complete, True))
        self.assertFalse(complete_disposal({'resource_changes': []}, True))

    def test_initializer_removal_only_in_complete_disposal(self):
        plan = {'resource_changes': [row(INITIALIZER, ['delete']), row('y', ['delete'])]}
        with self.assertRaisesRegex(ValueError, 'reinitialization is denied'):
            protect_initializers(plan)
        protect_initializers(plan, True)

    def test_disposal_plan_still_requires_deletes_only(self):
        plan = {'resource_changes': [row(ESIGNET_PVC, ['delete'], 'kubernetes_persistent_volume_claim_v1'), row('x', ['create'])]}
        with self.assertRaises(ValueError):
            assert_plan(plan, [ESIGNET_PVC, 'x'], True)
        assert_plan({'resource_changes': [row(ESIGNET_PVC, ['delete'], 'kubernetes_persistent_volume_claim_v1')]}, [ESIGNET_PVC], True)


class TeardownReview(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.kit, self.bundle, self.store, self.candidate = root/'kit', root/'bundle', root/'store', root/'candidate'
        for d in (self.kit/'scripts/operations', self.kit/'terraform/layers/mosip', self.kit/'terraform/upstream/x',
                  self.kit/'.github/workflows', self.bundle, self.store):
            d.mkdir(parents=True)
        for name, data in (('scripts/operations/a.py', b'a'), ('terraform/layers/mosip/main.tf', b'tf'),
                           ('terraform/upstream/x/skip.tf', b'up'), ('upstream-lock.json', b'{}'),
                           ('terraform/esignet-lock.json', b'{}'), ('sandbox-kit.config.json', b'{}'),
                           ('scripts/implementation/kit_environments.py', b'kit'),
                           ('.github/workflows/sandbox-kit-reference-stages.yml', b'wf')):
            (self.kit/name).parent.mkdir(parents=True, exist_ok=True)
            (self.kit/name).write_bytes(data)
        def put(base, name, data):
            path = base/name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(data)
            return {'path': rp.BUNDLE+name, 'sha256': sha(data), 'private': True}
        shared = [put(self.bundle, n, n.encode()) for n in ('inventory.json', 'tools/kubectl', 'main.kubeconfig', 'observ.kubeconfig')]
        mosip_vars = put(self.bundle, 'mosip.tfvars.json', b'{"m":1}')
        guard = {'account': '999900001111', 'region': 'ap-south-1', 'inventory': {'path': shared[0]['path'], 'sha256': shared[0]['sha256']},
                 'kubectl': {'path': shared[1]['path'], 'sha256': shared[1]['sha256']},
                 'clusters': {c: {'kubeconfig': {'path': r['path'], 'sha256': r['sha256']}, 'kube_system_uid': c}
                              for c, r in (('main', shared[2]), ('observ', shared[3]))}}
        self.source = {'environment': REFERENCE, 'kit_revision': 'old', 'expires_at': 'x', 'stages': {'mosip': {
            'capacity_apply_allowed': False, 'approved': True, 'tfvars_path': mosip_vars['path'], 'tfvars_sha256': mosip_vars['sha256'],
            'bound_files': shared + [mosip_vars, {'path': rp.SOURCE+'old.py', 'sha256': sha(b'old'), 'private': False}],
            'capability': {'phase': 'services', 'guard': guard}, 'plan_path': rp.BUNDLE+'prepared.tfplan'}}}
        self.reviews = {}
        for name, files in (('platform', {'main.kubeconfig': b'main.kubeconfig', 'platform.tfvars.json': b'{"p":1}', 'charts/c.tgz': b'chart'}),
                            ('capacity', {'machines.tfvars.json': b'{"c":1}'})):
            rows = [put(self.store, name+'/'+n, d) for n, d in files.items()]
            for r in rows:  # Store layout mirrors a review prefix.
                r['path'] = rp.BUNDLE+r['path'][len(rp.BUNDLE)+len(name)+1:]
            tfvars = next(r for r in rows if r['path'].endswith('.tfvars.json'))
            stage = {'tfvars_path': tfvars['path'], 'tfvars_sha256': tfvars['sha256'], 'bound_files': rows + [
                {'path': rp.BUNDLE+'prepared.tfplan', 'sha256': sha(b'p'), 'private': True}], 'bootstrap': {'x': 1}, 'reapply': True}
            raw = json.dumps({'environment': REFERENCE, 'stages': {name: stage}}).encode()
            digest = sha(raw)
            (self.store/name/'stage.json').write_bytes(raw)
            self.reviews[name] = digest
        self.prefix = {self.reviews[n]: n for n in self.reviews}

    def fetch(self, digest, name, target):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((self.store/self.prefix[digest]/name).read_bytes())

    def prepared(self):
        return rp.destroy_prepare(json.loads(json.dumps(self.source)), self.bundle,
                                  self.reviews['platform']+self.reviews['capacity'], self.fetch, kit=self.kit)

    def test_prepare_composes_three_plain_disposal_stages(self):
        review = self.prepared()
        self.assertEqual(tuple(review['stages']), rp.DESTROY_STAGES)
        stages = rp.destroy_stages(review)
        guard = self.source['stages']['mosip']['capability']['guard']
        for stage in stages:
            self.assertEqual((stage['disposal'], stage['approved'], stage['capacity_apply_allowed'], stage['retained_addresses']), (True, False, False, []))
            self.assertEqual(stage['destroy_guard'], guard)
            paths = {r['path'] for r in stage['bound_files']}
            self.assertIn(rp.SOURCE+'scripts/operations/a.py', paths)
            self.assertNotIn(rp.SOURCE+'old.py', paths)
            self.assertNotIn(rp.SOURCE+'terraform/upstream/x/skip.tf', paths)
            self.assertNotIn(rp.BUNDLE+'prepared.tfplan', paths)
            self.assertTrue({guard['inventory']['path'], guard['kubectl']['path']} <= paths)
            self.assertFalse({'capability', 'bootstrap', 'reapply', 'plan_path'} & set(stage))
        self.assertEqual((self.bundle/'charts/c.tgz').read_bytes(), b'chart')
        self.assertEqual(sorted(rp.inventory(review))[:2], ['charts/c.tgz', 'inventory.json'])

    def test_prepare_rejects_colliding_or_tampered_inputs(self):
        (self.bundle/'main.kubeconfig').write_bytes(b'different')
        self.source['stages']['mosip']['bound_files'][2]['sha256'] = sha(b'different')
        self.source['stages']['mosip']['capability']['guard']['clusters']['main']['kubeconfig']['sha256'] = sha(b'different')
        with self.assertRaisesRegex(ValueError, 'collide'):
            self.prepared()

    def test_prepare_rejects_wrong_review_digest_and_short_detail(self):
        with self.assertRaisesRegex(ValueError, 'review digests'):
            rp.destroy_prepare(self.source, self.bundle, 'abc', self.fetch, kit=self.kit)
        (self.store/'platform/stage.json').write_bytes(b'{"tampered": true}')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            self.prepared()

    def test_execution_binds_three_plans_and_approval_enables_only_machine_disposal(self):
        review = self.prepared()
        review['kit_revision'], review['expires_at'] = 'new', (NOW + datetime.timedelta(hours=2)).isoformat()
        run = self.store/'run'; run.mkdir()
        plans = {'mosip': [row('module.a.helm_release.application', ['delete'])],
                 'platform': [row('helm_release.rancher', ['delete'])],
                 'capacity': [row('aws_instance.x', ['delete'], 'aws_instance', {'id': 'i-1', 'tags': {
                     'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': NAMES['label']}})]}
        for name, stage in review['stages'].items():
            plan = json.dumps({'resource_changes': plans[name]}).encode()
            (run/('destroy-'+name+'.tfplan')).write_bytes(b'binary-'+name.encode())
            (run/('destroy-'+name+'-plan.json')).write_bytes(plan)
            stage.update(allowed_addresses=[r['address'] for r in plans[name]], plan_sha256=sha(b'binary-'+name.encode()), plan_json_sha256=sha(plan))
        (run/'proposed-stage.json').write_bytes(json.dumps(review).encode())
        fetch = lambda name, target: target.write_bytes((run/name).read_bytes())
        executed = rp.destroy_execution(self.bundle, 'new', fetch)
        for name, stage in executed['stages'].items():
            self.assertEqual(stage['plan_path'], rp.BUNDLE+'destroy/destroy-'+name+'.tfplan')
            self.assertIn({'path': stage['plan_json_path'], 'sha256': stage['plan_json_sha256'], 'private': True}, stage['bound_files'])
        _, digest, _ = rp.approve(executed, 'user-2026-11-10-teardown', self.bundle, self.candidate, 'new', NOW, run=self.fake_s3)
        approved = json.loads((self.candidate/'stage.json').read_bytes())
        self.assertEqual(sha((self.candidate/'stage.json').read_bytes()), digest)
        self.assertEqual([s['capacity_apply_allowed'] for s in approved['stages'].values()], [False, False, True])
        self.assertTrue(all(s['approved'] and s['authorization_id'] == 'user-2026-11-10-teardown' for s in approved['stages'].values()))
        summary = rp.summary(approved, digest, 'src', 'approve-review', 'user-2026-11-10-teardown', (1, 2))
        self.assertEqual(summary['deletes'], {'mosip': 1, 'platform': 1, 'capacity': 1})

    def execution_with(self, managed_by_stage, disposed):
        review = self.prepared()
        review['kit_revision'] = 'new'
        run = self.store/'run'; run.mkdir(exist_ok=True)
        for name, stage in review['stages'].items():
            rows = managed_by_stage[name]
            plan = json.dumps({'resource_changes': rows}).encode()
            (run/('destroy-'+name+'.tfplan')).write_bytes(b'b-'+name.encode()); (run/('destroy-'+name+'-plan.json')).write_bytes(plan)
            stage.update(allowed_addresses=[r['address'] for r in rows], plan_sha256=sha(b'b-'+name.encode()), plan_json_sha256=sha(plan))
            if name in disposed:
                stage['already_disposed'] = True
        (run/'proposed-stage.json').write_bytes(json.dumps(review).encode())
        return rp.destroy_execution(self.bundle, 'new', lambda name, target: target.write_bytes((run/name).read_bytes()))

    def test_execution_accepts_only_leading_already_disposed_layers(self):
        machine = row('aws_instance.x', ['delete'], 'aws_instance', {'id': 'i-1', 'tags': {
            'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': NAMES['label']}})
        executed = self.execution_with({'mosip': [], 'platform': [row('helm_release.r', ['delete'])], 'capacity': [machine]}, {'mosip'})
        self.assertTrue(executed['stages']['mosip']['already_disposed'])
        with self.assertRaisesRegex(ValueError, 'leading layers'):
            self.execution_with({'mosip': [row('helm_release.m', ['delete'])], 'platform': [], 'capacity': [machine]}, {'platform'})
        with self.assertRaisesRegex(ValueError, 'cannot plan resource changes'):
            self.execution_with({'mosip': [row('helm_release.m', ['delete'])], 'platform': [row('helm_release.r', ['delete'])], 'capacity': [machine]}, {'mosip'})

    def test_execution_rejects_a_plan_that_keeps_or_creates_owners(self):
        review = self.prepared()
        review['kit_revision'] = 'new'
        run = self.store/'run'; run.mkdir()
        for name, stage in review['stages'].items():
            plan = json.dumps({'resource_changes': [row('helm_release.k', ['update'])]}).encode()
            (run/('destroy-'+name+'.tfplan')).write_bytes(b'b'); (run/('destroy-'+name+'-plan.json')).write_bytes(plan)
            stage.update(allowed_addresses=['helm_release.k'], plan_sha256=sha(b'b'), plan_json_sha256=sha(plan))
        (run/'proposed-stage.json').write_bytes(json.dumps(review).encode())
        with self.assertRaisesRegex(ValueError, 'delete exactly'):
            rp.destroy_execution(self.bundle, 'new', lambda name, target: target.write_bytes((run/name).read_bytes()))

    def fake_s3(self, argv, **kwargs):
        import types
        if 'list-objects-v2' in argv:
            if not hasattr(self, 'listed'):
                self.listed = True
                return types.SimpleNamespace(returncode=0, stdout=b'{}', stderr=b'')
            prefix = argv[argv.index('--prefix')+1]
            objects = [{'Key': prefix+p.relative_to(self.candidate).as_posix(), 'Size': p.stat().st_size}
                       for p in self.candidate.rglob('*') if p.is_file()]
            return types.SimpleNamespace(returncode=0, stdout=json.dumps({'Contents': objects}).encode(), stderr=b'')
        return types.SimpleNamespace(returncode=0, stdout=b'', stderr=b'')


class StageRebuild(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.kit, self.bundle, self.candidate, self.run = root/'kit', root/'bundle', root/'candidate', root/'run'
        for d in (self.kit/'scripts/operations', self.kit/'.github/workflows', self.kit/'terraform/layers/machines', self.bundle, self.run):
            d.mkdir(parents=True)
        for name in ('scripts/operations/a.py', 'upstream-lock.json', 'terraform/esignet-lock.json',
                     '.github/workflows/sandbox-kit-reference-stages.yml', 'terraform/layers/machines/main.tf',
                     'sandbox-kit.config.json', 'scripts/implementation/kit_environments.py'):
            (self.kit/name).parent.mkdir(parents=True, exist_ok=True)
            (self.kit/name).write_bytes(name.encode())
        (self.bundle/'machines.tfvars.json').write_bytes(b'{"m":1}')
        (self.bundle/'prepared.tfplan').write_bytes(b'old')
        tfvars = {'path': rp.BUNDLE+'machines.tfvars.json', 'sha256': sha(b'{"m":1}'), 'private': True}
        self.review = {'environment': REFERENCE, 'kit_revision': 'old', 'expires_at': 'x', 'stages': {'capacity': {
            'approved': True, 'authorization_id': 'user-old', 'capacity_apply_allowed': True, 'reapply': True, 'disposal': False,
            'tfvars_path': tfvars['path'], 'tfvars_sha256': tfvars['sha256'], 'plan_path': rp.BUNDLE+'prepared.tfplan',
            'bound_files': [tfvars, {'path': rp.BUNDLE+'prepared.tfplan', 'sha256': sha(b'old'), 'private': True},
                            {'path': rp.SOURCE+'gone.py', 'sha256': sha(b'gone'), 'private': False}]}}}

    def test_rebind_execution_and_approval_for_a_fresh_capacity_deployment(self):
        rebound = rp.stage_rebind(json.loads(json.dumps(self.review)), kit=self.kit)
        stage = rebound['stages']['capacity']
        self.assertEqual((stage['approved'], stage['capacity_apply_allowed']), (False, False))
        self.assertFalse({'reapply', 'disposal', 'plan_path', 'authorization_id'} & set(stage))
        paths = {r['path'] for r in stage['bound_files']}
        self.assertIn(rp.SOURCE+'terraform/layers/machines/main.tf', paths)
        self.assertNotIn(rp.SOURCE+'gone.py', paths)
        self.assertNotIn(rp.BUNDLE+'prepared.tfplan', paths)
        rebound['kit_revision'], rebound['expires_at'] = 'new', (NOW + datetime.timedelta(hours=2)).isoformat()
        plan = json.dumps({'resource_changes': []}).encode()
        (self.run/'prepared.tfplan').write_bytes(b'new-plan'); (self.run/'prepared-plan.json').write_bytes(plan)
        stage.update(allowed_addresses=['aws_instance.x'], plan_sha256=sha(b'new-plan'), plan_json_sha256=sha(plan))
        (self.run/'proposed-stage.json').write_bytes(json.dumps(rebound).encode())
        fetch = lambda name, target: target.write_bytes((self.run/name).read_bytes())
        import reference_capacity
        checked = []
        original = reference_capacity.validate_capacity
        reference_capacity.validate_capacity = lambda *a: checked.append(a)
        try:
            executed = rp.stage_execution(self.bundle, 'new', fetch)
        finally:
            reference_capacity.validate_capacity = original
        self.assertEqual(checked[0][1:], (['aws_instance.x'], False, False))
        stage = executed['stages']['capacity']
        self.assertEqual(stage['plan_path'], rp.BUNDLE+'prepared.tfplan')
        self.assertIn({'path': rp.BUNDLE+'prepared.tfplan', 'sha256': sha(b'new-plan'), 'private': True}, stage['bound_files'])
        teardown = TeardownReview('fake_s3'); teardown.candidate = self.candidate
        rp.approve(executed, 'user-2026-11-10-rebuild', self.bundle, self.candidate, 'new', NOW, run=teardown.fake_s3)
        approved = json.loads((self.candidate/'stage.json').read_bytes())['stages']['capacity']
        self.assertEqual((approved['approved'], approved['capacity_apply_allowed']), (True, True))
        summary = rp.summary({'stages': {'capacity': approved}, 'environment': REFERENCE, 'kit_revision': 'new', 'expires_at': 'x'}, 'h', 's', 'a', 'r', (1, 1))
        self.assertEqual((summary['stage'], summary['owners']), ('capacity', 1))

    def test_mosip_completion_binds_its_started_record(self):
        stage = dict(self.review['stages']['capacity'], bootstrap={'kubernetes': {'cluster_uids': {'main': 'u1', 'observ': 'u2'}}})
        review = {'environment': REFERENCE, 'kit_revision': 'old', 'expires_at': 'x', 'stages': {'mosip': stage}}
        generation = sha(json.dumps({'main': 'u1', 'observ': 'u2'}, sort_keys=True).encode())
        fetched = []
        def fetch(status):
            def record(key, target):
                fetched.append(key); target.write_bytes(json.dumps({'binding': {'inputs_sha256': 'i'}, 'status': status}).encode())
            return record
        rebound = rp.started_recover(json.loads(json.dumps(review)), self.bundle, fetch('started'), kit=self.kit, name='mosip')
        stage = rebound['stages']['mosip']
        self.assertEqual(fetched, ['environments/' + REFERENCE + '/initialization/' + generation + '/mosip.json'])
        self.assertIs(stage['mosip_completion_recovery'], True)
        self.assertNotIn('observation_preinitialization_recovery', stage)
        self.assertEqual(stage['bootstrap']['previous_initialization_record']['path'], rp.BUNDLE+'previous-initialization.json')
        self.assertFalse(stage['approved'])
        self.assertNotIn('mosip_completion_recovery', rp.stage_rebind(rebound, kit=self.kit)['stages']['mosip'])
        with self.assertRaisesRegex(ValueError, 'started record'):
            rp.started_recover(json.loads(json.dumps(review)), self.bundle, fetch('verified'), kit=self.kit, name='mosip')
        with self.assertRaisesRegex(ValueError, 'bootstrap review'):
            rp.started_recover(json.loads(json.dumps(review)), self.bundle, fetch('started'), kit=self.kit, name='observation')

    def test_mosip_completion_carries_the_record_start_as_the_loaded_rows_bound(self):
        import datetime as dt
        window = {'seed_not_before': 'a', 'seed_not_after': 'b', 'not_before': '2026-11-24T10:49:30+00:00', 'not_after': '2026-11-24T16:39:30+00:00'}
        def review(masterdata=True):
            bootstrap = {'kubernetes': {'cluster_uids': {'main': 'u1', 'observ': 'u2'}}}
            if masterdata:
                bootstrap['masterdata'] = {'window': dict(window)}
            return {'environment': REFERENCE, 'kit_revision': 'old', 'expires_at': 'x', 'stages': {'mosip': dict(self.review['stages']['capacity'], bootstrap=bootstrap)}}
        def fetch(key, target):
            target.write_bytes(json.dumps({'binding': {'inputs_sha256': 'i'}, 'status': 'started'}).encode())
        keys = []
        def at(value):
            def record_time(key):
                keys.append(key)
                return value
            return record_time
        started = dt.datetime(2026, 11, 24, 1, 58, 18, tzinfo=dt.timezone.utc)
        out = rp.started_recover(review(), self.bundle, fetch, kit=self.kit, name='mosip', record_time=at(started))
        self.assertEqual(out['stages']['mosip']['bootstrap']['masterdata']['window']['loaded_not_before'], '2026-11-24T01:58:18+00:00')
        self.assertTrue(keys[0].endswith('/mosip.json'))
        # a record written after the window starts, or no timestamp provider, or no masterdata window: nothing is added
        later = dt.datetime(2026, 11, 24, 11, 0, tzinfo=dt.timezone.utc)
        self.assertNotIn('loaded_not_before', rp.started_recover(review(), self.bundle, fetch, kit=self.kit, name='mosip', record_time=at(later))['stages']['mosip']['bootstrap']['masterdata']['window'])
        self.assertNotIn('loaded_not_before', rp.started_recover(review(), self.bundle, fetch, kit=self.kit, name='mosip')['stages']['mosip']['bootstrap']['masterdata']['window'])
        self.assertIs(rp.started_recover(review(False), self.bundle, fetch, kit=self.kit, name='mosip', record_time=at(started))['stages']['mosip']['mosip_completion_recovery'], True)
        with self.assertRaisesRegex(ValueError, 'carry a zone'):
            rp.started_recover(review(), self.bundle, fetch, kit=self.kit, name='mosip', record_time=at(started.replace(tzinfo=None)))

    def test_rebind_rejects_capability_and_lifecycle_reviews(self):
        lifecycle = {'environment': REFERENCE, 'stages': {'capacity': {'action': 'pause', 'bound_files': []}}}
        capability = {'environment': REFERENCE, 'stages': {'mosip': {'capability': {}, 'bound_files': []}}}
        for review in (lifecycle, capability):
            with self.assertRaisesRegex(ValueError, 'ordinary deployment stage'):
                rp.stage_rebind(review, kit=self.kit)


class ClusterHandoff(unittest.TestCase):
    def test_new_clusters_ips_password_and_identities_are_bound(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        root = Path(temp.name); kit, bundle, runs = root/'kit', root/'bundle', root/'runs'
        for d in (kit/'scripts/operations', kit/'.github/workflows', bundle/'tools', runs/'h'/'hosts', runs/'c'):
            d.mkdir(parents=True)
        for name in ('scripts/operations/a.py', 'upstream-lock.json', 'terraform/esignet-lock.json',
                     'sandbox-kit.config.json', 'scripts/implementation/kit_environments.py',
                     '.github/workflows/sandbox-kit-reference-stages.yml'):
            (kit/name).parent.mkdir(parents=True, exist_ok=True); (kit/name).write_bytes(b'x')
        files = {'main.kubeconfig': 'server: https://10.0.3.201:6443\n', 'observ.kubeconfig': 'server: https://10.0.3.187:6443\n',
                 'main.tfvars.json': json.dumps({'nfs': '10.0.3.201', 'other': '10.0.3.2010', 'node': '10.0.3.12', 'obs': '10.0.3.187',
                                                 'credential_sha256': sha(json.dumps({'password': 'OldSecretValue1234'}).encode())}),
                 'postgres-services.conf': '[kit_a]\nhost=10.0.3.201\nuser=postgres\npassword=OldSecretValue1234\n',
                 'inputs/external/postgres-credential.json': json.dumps({'password': 'OldSecretValue1234'}),
                 'inventory.json': '{"old": true}', 'tools/kubectl': '#!/bin/sh\n'}
        rows = []
        for name, text in files.items():
            (bundle/name).parent.mkdir(parents=True, exist_ok=True); (bundle/name).write_text(text)
            rows.append({'path': rp.BUNDLE+name, 'sha256': sha(text.encode()), 'private': True})
        ref = lambda n: {'path': rp.BUNDLE+n, 'sha256': sha(files[n].encode())}
        review = {'environment': REFERENCE, 'stages': {'platform': {'approved': True, 'capacity_apply_allowed': False,
            'tfvars_path': rp.BUNDLE+'main.tfvars.json', 'tfvars_sha256': sha(files['main.tfvars.json'].encode()), 'bound_files': rows,
            'bootstrap': {'kubernetes': {'kubectl': ref('tools/kubectl'), 'kubeconfigs': {'main': ref('main.kubeconfig'), 'observ': ref('observ.kubeconfig')},
                                         'cluster_uids': {'main': 'old', 'observ': 'old'}}, 'postgres': {'service_file': ref('postgres-services.conf')}}}}}
        (runs/'h'/'hosts'/'main.kubeconfig').write_text('server: https://10.0.3.129:6443\n')
        (runs/'h'/'hosts'/'observ.kubeconfig').write_text('server: https://10.0.3.108:6443\n')
        (runs/'h'/'hosts'/'postgres.password').write_text('NewSecretValue98765\n')
        (runs/'c'/'foundation-inventory.json').write_text('{"new": true}')
        def fetch_for(run):
            folder = runs/('h' if run == '11' else 'c')
            return lambda name, target: target.write_bytes((folder/name).read_bytes())
        uid = lambda tool, config: '00000000-0000-0000-0000-00000000000' + ('1' if 'main' in config.name else '2')
        stage = rp.cluster_handoff(review, bundle, '11x22', fetch_for, uid, kit=kit)['stages']['platform']
        tfvars = json.loads((bundle/'main.tfvars.json').read_text())
        credential = sha((bundle/'inputs/external/postgres-credential.json').read_bytes())
        self.assertEqual(tfvars, {'nfs': '10.0.3.129', 'other': '10.0.3.2010', 'node': '10.0.3.12', 'obs': '10.0.3.108',
                                  'credential_sha256': credential})
        self.assertIn('password=NewSecretValue98765', (bundle/'postgres-services.conf').read_text())
        self.assertIn('NewSecretValue98765', (bundle/'inputs/external/postgres-credential.json').read_text())
        self.assertEqual((bundle/'inventory.json').read_text(), '{"new": true}')
        kube = stage['bootstrap']['kubernetes']
        self.assertEqual(kube['cluster_uids']['main'][-1], '1')
        for record in (kube['kubeconfigs']['main'], stage['bootstrap']['postgres']['service_file']):
            self.assertEqual(record['sha256'], sha((bundle/record['path'][len(rp.BUNDLE):]).read_bytes()))
        self.assertEqual(stage['tfvars_sha256'], sha((bundle/'main.tfvars.json').read_bytes()))
        bound = {r['path']: r['sha256'] for r in stage['bound_files']}
        self.assertEqual(bound[rp.BUNDLE+'postgres-services.conf'], sha((bundle/'postgres-services.conf').read_bytes()))
        self.assertFalse(stage['approved'])


class RancherAgentOwnership(unittest.TestCase):
    def agent(self, labels, env):
        from rancher_integration import HOST
        env = dict({'CATTLE_SERVER': HOST}, **env)
        return {'kind': 'Deployment', 'metadata': {'name': 'cattle-cluster-agent', 'namespace': 'cattle-system', 'labels': labels},
                'spec': {'template': {'spec': {'containers': [{'env': [{'name': k, 'value': v} for k, v in env.items()]}]}}}}

    def test_kit_import_and_rancher_reconciled_agents_are_owned(self):
        from rancher_integration import validate_managed_agent
        validate_managed_agent(self.agent({'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': NAMES['label']}, {}))
        validate_managed_agent(self.agent(None, {'CATTLE_K8S_MANAGED': 'true', 'CATTLE_CLUSTER': 'true'}))
        for labels, env in (({'app': 'other'}, {'CATTLE_K8S_MANAGED': 'true', 'CATTLE_CLUSTER': 'true'}), (None, {})):
            with self.assertRaisesRegex(ValueError, 'not the owned Main'):
                validate_managed_agent(self.agent(labels, env))


class CanonicalImages(unittest.TestCase):
    def test_rendered_tag_digest_image_maps_to_the_locked_platform_digest(self):
        from pin_manifest_images import pin_images
        lock = {'foundation_vendor_image_manifests': [], 'reference_image_manifests': [{
            'status': 'manifest_resolved', 'registry': 'registry.k8s.io', 'repository': 'ingress-nginx/controller',
            'image': 'registry.k8s.io/ingress-nginx/controller:v1.10.0@sha256:' + 'a'*64, 'linux_amd64_digest': 'sha256:' + 'b'*64,
            'tag_or_digest': 'v1.10.0'}]}
        docs = [{'spec': {'template': {'spec': {'containers': [{'image': 'registry.k8s.io/ingress-nginx/controller:v1.10.0@sha256:' + 'a'*64}]}}}}]
        self.assertEqual(pin_images(docs, lock), 1)
        self.assertEqual(docs[0]['spec']['template']['spec']['containers'][0]['image'], 'registry.k8s.io/ingress-nginx/controller@sha256:' + 'b'*64)


class RancherFinalizers(unittest.TestCase):
    def run_release(self, rancher_present=False):
        from destroy_guard import release_orphaned_rancher_finalizers
        calls = []
        role = {'kind': 'Role', 'apiVersion': 'rbac.authorization.k8s.io/v1', 'metadata': {'name': 'r',
                'finalizers': ['wrangler.cattle.io/auth-prov-v2-role', 'example.com/keep']}}
        plain = {'kind': 'ConfigMap', 'apiVersion': 'v1', 'metadata': {'name': 'c', 'finalizers': ['example.com/keep']}}
        class Commands:
            environment = REFERENCE
            def invoke(self, phase, argv, timeout=None):
                calls.append(argv)
                if 'deployment' in argv:
                    return b'deployment.apps/rancher\n' if rancher_present else b''
                if 'api-resources' in argv:
                    return b'roles.rbac.authorization.k8s.io\nconfigmaps\nevents\n'
                if 'namespace' in argv and 'ingress-nginx' in argv:
                    return json.dumps({'metadata': {'name': 'ingress-nginx', 'finalizers': ['controller.cattle.io/namespace-auth']},
                                       'status': {'phase': 'Terminating'}}).encode()
                if 'namespace' in argv and 'keycloak' in argv:
                    return json.dumps({'status': {'phase': 'Active'}}).encode()
                if 'namespace' in argv and 'cattle-system' in argv:
                    return json.dumps({'metadata': {'name': 'cattle-system'}, 'status': {'phase': 'Terminating'}}).encode()
                if 'get' in argv and '-n' in argv and 'cattle-system' in argv:
                    return b''  # kubectl prints nothing for an empty namespace with --ignore-not-found
                if 'get' in argv and '-n' in argv:
                    return json.dumps({'items': [role, plain]}).encode()
                return b''
        review = {'destroy_guard': {'kubectl': {'path': '/k'}, 'clusters': {'observ': {'kubeconfig': {'path': '/o'}}}}}
        plan = {'resource_changes': [
            {'mode': 'managed', 'type': 'kubernetes_namespace_v1', 'change': {'actions': ['delete'], 'before': {'metadata': [{'name': n}]}}}
            for n in ('cattle-system', 'ingress-nginx', 'keycloak')]}
        return release_orphaned_rancher_finalizers(Commands(), review, plan), calls

    def test_only_cattle_finalizers_in_terminating_target_namespaces_are_released(self):
        result, calls = self.run_release()
        self.assertEqual(result['released'], ['ingress-nginx/Role.rbac.authorization.k8s.io/r wrangler.cattle.io/auth-prov-v2-role',
                                              'ingress-nginx/Namespace/ingress-nginx controller.cattle.io/namespace-auth'])
        patch, namespace_patch = [c for c in calls if 'patch' in c]
        self.assertNotIn('-n', namespace_patch)
        self.assertEqual(json.loads(namespace_patch[namespace_patch.index('-p') + 1])[1]['value'], [])
        ops = json.loads(patch[patch.index('-p') + 1])
        self.assertEqual(ops[1]['value'], ['example.com/keep'])
        self.assertEqual(ops[0]['op'], 'test')
        self.assertTrue(all('/o' in c for c in calls))
        self.assertFalse(any('events' in c[c.index('get') + 1] for c in calls if 'get' in c and '-n' in c and 'namespace' not in c))

    def test_nothing_is_released_while_rancher_runs(self):
        result, calls = self.run_release(rancher_present=True)
        self.assertEqual(result['released'], [])
        self.assertFalse(any('patch' in c for c in calls))


class SurvivorAudit(unittest.TestCase):
    def audit(self, instances, volumes, states):
        import types
        from destroy_guard import survivor_audit
        from run_summary import outcome
        responses = {'describe-volumes': {'Volumes': volumes}, 'describe-nat-gateways': {'NatGateways': [{'NatGatewayId': 'nat-1'}]}}
        class Commands:
            environment = REFERENCE
            def invoke(self, phase, argv, timeout=None):
                if argv[0] == 'terraform':
                    return '\n'.join(states.get(Path(argv[1].split('=', 1)[1]).name, [])).encode()
                if 'describe-instances' in argv:
                    shared = 'Name=tag:KitRole,Values=wireguard' in argv
                    rows = [{'InstanceId': 'i-wg', 'State': {'Name': 'running'}, 'InstanceType': 't3a.micro', 'Tags': [{'Key': 'KitRole', 'Value': 'wireguard'}]}] if shared else instances
                    return json.dumps({'Reservations': [{'Instances': rows}]}).encode()
                return json.dumps(responses[argv[argv.index('ec2')+1]]).encode()
        result = survivor_audit(Commands(), {'mosip': Path('/x/mosip'), 'platform': Path('/x/platform'), 'capacity': Path('/x/machines')})
        return result, outcome({'action': 'destroy', 'survivors': result})['survivors']

    def test_clean_teardown_records_retained_shared_access(self):
        result, summary = self.audit([{'InstanceId': 'i-old', 'State': {'Name': 'terminated'}, 'Tags': []}], [], {})
        self.assertTrue(result['complete'])
        self.assertEqual(summary['retained_shared_access'], ['i-wg:running:t3a.micro'])
        self.assertEqual(summary['retained_nat_gateways'], ['nat-1'])
        self.assertEqual(summary['terraform_managed_owners'], {'mosip': 0, 'platform': 0, 'capacity': 0})

    def test_plan_time_data_lookups_are_not_surviving_owners(self):
        lookups = ['module.applications[0].module.common_copies.data.kubernetes_config_map_v1.source["a/b"]',
                   'data.kubernetes_secret_v1.x', 'module.applications[0].module.config_copies.data.kubernetes_secret_v1.source["c/d"]']
        result, summary = self.audit([], [], {'mosip': lookups})
        self.assertTrue(result['complete'])
        self.assertEqual(result['owned_survivors'], 0)
        self.assertEqual(result['terraform_managed_owners']['mosip'], 0)
        self.assertEqual(result['plan_time_data_lookups_ignored']['mosip'], 3)  # reported, never hidden

    def test_a_managed_resource_next_to_data_lookups_still_fails_the_audit(self):
        result, _ = self.audit([], [], {'mosip': ['module.m.data.kubernetes_secret_v1.s', 'module.m.helm_release.application["x"]']})
        self.assertFalse(result['complete'])
        self.assertEqual((result['terraform_managed_owners']['mosip'], result['owned_survivors']), (1, 1))

    def test_managed_state_entries_splits_resources_from_data(self):
        from destroy_guard import managed_state_entries
        managed, data = managed_state_entries(['aws_instance.host["a"]', '', 'data.aws_ami.x', 'module.a.data.kubernetes_secret_v1.y',
                                               'module.a.kubernetes_secret_v1.z', 'module.metadata.aws_ebs_volume.v'])
        self.assertEqual(managed, ['aws_instance.host["a"]', 'module.a.kubernetes_secret_v1.z', 'module.metadata.aws_ebs_volume.v'])
        self.assertEqual(data, ['data.aws_ami.x', 'module.a.data.kubernetes_secret_v1.y'])

    def test_owned_survivors_fail_the_audit(self):
        result, _ = self.audit([{'InstanceId': 'i-1', 'State': {'Name': 'stopped'}, 'Tags': []}],
                               [{'VolumeId': 'vol-1', 'State': 'available', 'Size': 100}], {'machines': ['aws_ebs_volume.data']})
        self.assertFalse(result['complete'])
        self.assertEqual(result['owned_survivors'], 3)  # both ownership selectors see the same owners once
        self.assertEqual(result['owned_instances'], ['i-1:stopped'])


if __name__ == '__main__':
    unittest.main()


class TeardownHandoff(unittest.TestCase):
    """A retained reference MOSIP or platform review becomes a disposal source for live clusters, with no Rancher or
    masterdata run, and a MOSIP source gets the two-cluster teardown guard."""
    def build(self, stage_name):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        root = Path(temp.name); kit, bundle, runs = root/'kit', root/'bundle', root/'runs'
        for d in (kit/'scripts/operations', kit/'.github/workflows', bundle/'tools', runs/'h'/'hosts', runs/'c'):
            d.mkdir(parents=True)
        for name in ('scripts/operations/a.py', 'upstream-lock.json', 'terraform/esignet-lock.json', 'sandbox-kit.config.json',
                     'scripts/implementation/kit_environments.py', '.github/workflows/sandbox-kit-reference-stages.yml'):
            (kit/name).parent.mkdir(parents=True, exist_ok=True); (kit/name).write_bytes(b'x')
        files = {'main.kubeconfig': 'server: https://10.0.3.201:6443\n', 'observ.kubeconfig': 'server: https://10.0.3.187:6443\n',
                 'mosip.tfvars.json': '{"nfs": "10.0.3.201"}', 'main.tfvars.json': '{"nfs": "10.0.3.201"}',
                 'rancher-handoff.json': '{"cluster_id": "c-aaaaa"}', 'postgres-services.conf': '[kit_a]\nuser=postgres\npassword=OldSecretValue1234\n',
                 'tools/kubectl': '#!/bin/sh\n'}
        rows = []
        for name, text in files.items():
            (bundle/name).parent.mkdir(parents=True, exist_ok=True); (bundle/name).write_text(text)
            rows.append({'path': rp.BUNDLE+name, 'sha256': sha(text.encode()), 'private': True})
        ref = lambda n: {'path': rp.BUNDLE+n, 'sha256': sha(files[n].encode())}
        tfvars = 'mosip.tfvars.json' if stage_name == 'mosip' else 'main.tfvars.json'
        bootstrap = {'kubernetes': {'kubectl': ref('tools/kubectl'), 'kubeconfigs': {'main': ref('main.kubeconfig'), 'observ': ref('observ.kubeconfig')},
                                    'cluster_uids': {'main': 'old', 'observ': 'old'}},
                     'rancher_handoff': ref('rancher-handoff.json'), 'postgres': {'service_file': ref('postgres-services.conf')}}
        if stage_name == 'mosip':
            bootstrap['masterdata'] = {'contract': ref('rancher-handoff.json'), 'window': {}}
        review = {'environment': REFERENCE, 'stages': {stage_name: {'approved': True, 'capacity_apply_allowed': False,
            'tfvars_path': rp.BUNDLE+tfvars, 'tfvars_sha256': sha(files[tfvars].encode()), 'bound_files': rows, 'bootstrap': bootstrap}}}
        (runs/'h'/'hosts'/'main.kubeconfig').write_text('server: https://10.0.3.129:6443\n')
        (runs/'h'/'hosts'/'observ.kubeconfig').write_text('server: https://10.0.3.108:6443\n')
        (runs/'h'/'hosts'/'postgres.password').write_text('NewSecretValue98765\n')
        (runs/'c'/'foundation-inventory.json').write_text('{"new": true}')
        def fetch_for(run):
            folder = runs/('h' if run == '11' else 'c')
            return lambda name, target: target.write_bytes((folder/name).read_bytes())
        uid = lambda tool, config: 'uid-' + config.name.split('.')[0]
        return review, bundle, kit, fetch_for, uid

    def test_mosip_source_needs_no_rancher_or_masterdata_run_and_gets_the_two_cluster_guard(self):
        review, bundle, kit, fetch_for, uid = self.build('mosip')
        stage = rp.teardown_handoff(review, bundle, '11x22', fetch_for, uid, kit=kit)['stages']['mosip']
        self.assertNotIn('rancher_handoff', stage['bootstrap'])
        self.assertNotIn('masterdata', stage['bootstrap'])
        guard = stage['destroy_guard']
        self.assertEqual(set(guard), {'account', 'region', 'inventory', 'kubectl', 'clusters'})
        self.assertEqual({c: v['kube_system_uid'] for c, v in guard['clusters'].items()}, {'main': 'uid-main', 'observ': 'uid-observ'})
        rows = {r['path']: r['sha256'] for r in stage['bound_files']}
        for record in (guard['inventory'], guard['kubectl'], guard['clusters']['main']['kubeconfig'], guard['clusters']['observ']['kubeconfig']):
            self.assertEqual(rows[record['path']], record['sha256'])
            self.assertEqual(record['sha256'], sha((bundle/record['path'][len(rp.BUNDLE):]).read_bytes()))
        self.assertEqual((bundle/'inventory.json').read_text(), '{"new": true}')
        self.assertIn(rp.BUNDLE+'rancher-handoff.json', rows)  # the file stays bound; the Terraform inputs may still read it
        self.assertFalse(stage['approved'])

    def test_platform_source_is_handed_off_without_a_guard(self):
        review, bundle, kit, fetch_for, uid = self.build('platform')
        stage = rp.teardown_handoff(review, bundle, '11x22', fetch_for, uid, kit=kit)['stages']['platform']
        self.assertNotIn('rancher_handoff', stage['bootstrap'])
        self.assertNotIn('destroy_guard', stage)
        self.assertIn('server: https://10.0.3.129', (bundle/'main.kubeconfig').read_text())

    def test_other_shapes_are_refused(self):
        review, bundle, kit, fetch_for, uid = self.build('mosip')
        with self.assertRaisesRegex(ValueError, 'hosts run'):
            rp.teardown_handoff(review, bundle, '11x22x33', fetch_for, uid, kit=kit)
        review['stages']['capacity'] = review['stages'].pop('mosip')
        with self.assertRaisesRegex(ValueError, 'platform or MOSIP'):
            rp.teardown_handoff(review, bundle, '11x22', fetch_for, uid, kit=kit)

    def test_destroy_prepare_accepts_a_plain_reference_source_with_the_guard(self):
        source = Path(rp.__file__).read_text()
        self.assertIn("plain.get('destroy_guard')", source)


class ReachReport(unittest.TestCase):
    def test_reports_the_step_where_a_client_stops(self):
        import socket
        import threading
        server = socket.socket(); server.bind(('127.0.0.1', 0)); server.listen(1)
        port = server.getsockname()[1]
        threading.Thread(target=lambda: server.accept()[0].close(), daemon=True).start()
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder)/'kubeconfig'
            config.write_text('clusters:\n- cluster:\n    server: https://127.0.0.1:%d\n' % port)
            report = rp.reach_report(config)
            self.assertIn('tcp 127.0.0.1:%d connected' % port, report)
            self.assertIn('tls handshake failed', report)
            server.close()
            self.assertIn('failed', rp.reach_report(config))
            config.write_text('nothing here')
            self.assertEqual(rp.reach_report(config), 'the kubeconfig names no API server')


class WorkflowNetwork(unittest.TestCase):
    def test_every_recipe_that_reads_a_live_cluster_gets_the_private_network(self):
        text = (Path(rp.__file__).parents[2]/'.github/workflows/sandbox-kit-reference-stages.yml').read_text()
        step = text[text.index('- name: Connect private cluster network'):]
        condition = next(line for line in step.splitlines() if line.strip().startswith('if:'))
        for recipe in ('cluster-handoff', 'teardown-handoff'):
            self.assertIn("startsWith(inputs.recipe, '%s')" % recipe, condition)
        # the recipes that read a cluster kubeconfig are exactly the ones the network step names
        source = Path(rp.__file__).read_text()
        self.assertIn('live_cluster_uid', source[source.index("elif name == 'teardown-handoff':"):source.index("elif name == 'teardown-handoff':")+200])

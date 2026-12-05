"""Interrupt the real one-shot path and recover without repeating mutations."""
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from reference_first_run import initialize_stage, InitializationRecord, FirstRun, handoff_lock_accepted, handoff_acceptable
from reference_runtime import digest


class FirstInitialization(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(); self.root.chmod(0o700)
        self.guard = patch.dict(os.environ, KIT_OPERATION_GUARD='environment/' + REFERENCE)
        self.guard.start(); self.addCleanup(self.guard.stop)
        self.remote = None; self.applies = 0; self.writes = 0
        self.fail_apply = False; self.fail_verify = False; self.fail_publish = False
        self.inputs = 'a'*64
        self.recreate = False

    def stage(self, action):
        directory = self.root / str(len(list(self.root.iterdir()))); directory.mkdir(mode=0o700)
        outer = self
        class Record:
            environment = REFERENCE
            stage = 'platform'
            path = directory / 'receipt.json'
            def restore(self):
                if outer.remote:
                    self.path.write_bytes(outer.remote); self.path.chmod(0o600)
            def publish(self):
                outer.writes += 1
                if outer.fail_publish: raise RuntimeError('S3 unavailable')
                outer.remote = self.path.read_bytes()
        class Plan:
            def verify_binary(self, phase):
                changes = [{'mode':'managed','type':'helm_release','address':'helm_release.init',
                    'change':{'actions':['create'],'after':{'name':'postgres-init'},'before':None}}] if outer.recreate else []
                return {'resource_changes': changes}
            def apply(self, phase):
                # Prove durable started precedes any actual mutation.
                assert json.loads(outer.remote)['status'] in ('started', 'verified')
                outer.applies += 1
                if outer.fail_apply: raise RuntimeError('runner interrupted after partial apply')
        def verify():
            if outer.fail_verify: raise ValueError('Actual initialization outcomes incomplete')
            return b'{"status":"verified","applied_version":"source-version"}'
        return initialize_stage(action, Plan(), Record(), 'source-version', self.inputs, lambda: True, verify)

    def test_scoped_obs_repair_keeps_original_inputs_and_updates_verified_binding(self):
        from reference_first_run import initialize_stage
        path = self.root/'obs-record.json'
        old = {'environment':REFERENCE,'version':'old-reviewed-source','inputs_sha256':self.inputs}
        original = json.dumps({'binding':old,'status':'started'}).encode()
        class Record:
            environment = REFERENCE
            stage = 'observation'
            def restore(record): path.write_bytes(original)
            def publish(record): pass
        record = Record(); record.path = path
        repairs=[]
        initialize_stage('recover',None,record,'new-reviewed-source',self.inputs,lambda:False,
            lambda:b'{"status":"verified","applied_version":"new-reviewed-source"}',
            recovery_apply=lambda:repairs.append('apply'),recovery_binding=old)
        self.assertEqual(repairs,['apply'])
        self.assertEqual(json.loads(path.read_bytes())['binding']['version'],'new-reviewed-source')
        with self.assertRaises(ValueError):
            initialize_stage('recover',None,record,'new-reviewed-source','b'*64,lambda:False,
                lambda:b'{}',recovery_apply=lambda:repairs.append('apply'),recovery_binding=old)
        self.assertEqual(repairs,['apply'])

    def test_partner_recovery_runs_only_from_started_receipt(self):
        from reference_first_run import initialize_stage
        path = self.root / 'partner-receipt.json'
        binding = {'environment': REFERENCE, 'version': 'source-version', 'inputs_sha256': self.inputs}
        path.write_text(json.dumps({'binding': binding, 'status': 'started'}))
        class Record:
            environment = REFERENCE
            stage = 'esignet-partner'
            def restore(record): pass
            def publish(record): pass
        record = Record(); record.path = path
        repairs = []
        verify = lambda: b'{"status":"verified","applied_version":"source-version"}'
        initialize_stage('recover', None, record, 'source-version', self.inputs, lambda: False, verify,
                         recovery_apply=lambda: repairs.append('resume'), recovery_binding=binding)
        self.assertEqual(repairs, ['resume'])
        with self.assertRaises(ValueError):
            initialize_stage('recover', None, record, 'source-version', self.inputs, lambda: False, verify,
                             recovery_apply=lambda: repairs.append('resume'), recovery_binding=binding)
        self.assertEqual(repairs, ['resume'])

    def test_first_deploy_then_reapply_retains_verified_record(self):
        self.assertTrue(self.stage('deploy')['initialized'])
        self.assertEqual(json.loads(self.remote)['status'], 'verified')
        self.assertFalse(self.stage('reapply')['initialized'])
        self.assertEqual(self.applies, 2)  # normal no-op-initializer reapply only

    def test_interrupted_apply_blocks_blind_retry_and_recovery_never_applies(self):
        self.fail_apply = True
        with self.assertRaises(RuntimeError): self.stage('deploy')
        self.assertEqual(json.loads(self.remote)['status'], 'started')
        self.fail_apply = False
        with self.assertRaises(ValueError): self.stage('deploy')
        self.assertEqual(self.applies, 1)
        self.stage('recover')
        self.assertEqual(self.applies, 1)
        self.assertEqual(json.loads(self.remote)['status'], 'verified')

    def test_incomplete_outcomes_prevent_recovery(self):
        self.fail_verify = True
        with self.assertRaises(ValueError): self.stage('deploy')
        with self.assertRaises(ValueError): self.stage('recover')
        self.assertEqual(self.applies, 1)
        self.assertEqual(json.loads(self.remote)['status'], 'started')

    def test_storage_failure_prevents_apply(self):
        self.fail_publish = True
        with self.assertRaises(RuntimeError): self.stage('deploy')
        self.assertEqual(self.applies, 0)

    def test_missing_record_cannot_make_verify_or_reapply_initialize(self):
        for action in ('verify', 'reapply', 'recover'):
            with self.assertRaises(ValueError): self.stage(action)
        self.assertEqual(self.applies, 0)

    def test_changed_inputs_cannot_recover_old_initialization(self):
        self.stage('deploy'); self.inputs = 'b'*64
        with self.assertRaises(ValueError): self.stage('recover')
        self.assertEqual(self.applies, 1)

    def test_verified_receipt_cannot_authorize_create_plan_even_on_deploy(self):
        self.stage('deploy'); self.recreate = True
        with self.assertRaises(ValueError): self.stage('deploy')
        self.assertEqual(self.applies, 1)

    def test_verified_record_still_checks_live_outcomes(self):
        self.stage('deploy'); self.fail_verify = True
        with self.assertRaises(ValueError): self.stage('reapply')
        self.assertEqual(self.applies, 1)


class RecordTransport(unittest.TestCase):
    def test_only_explicit_missing_key_is_absent_not_denied_or_timeout(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, KIT_OPERATION_GUARD='environment/' + REFERENCE):
            now = datetime.datetime.now(datetime.timezone.utc)
            commands = types.SimpleNamespace(environment=REFERENCE, work=Path(folder).resolve(), now=lambda: now, expiry=now+datetime.timedelta(hours=1))
            for error in (b'(AccessDenied)', b'(RequestTimeout)', b'network failure'):
                record = InitializationRecord(commands, 'platform', 'a'*64,
                    run=lambda *a, **kw: subprocess.CompletedProcess(a, 1, b'', error))
                with self.assertRaises(RuntimeError): record.restore()
            record = InitializationRecord(commands, 'platform', 'a'*64,
                run=lambda *a, **kw: subprocess.CompletedProcess(a, 1, b'', b'(NoSuchKey)'))
            record.restore(); self.assertFalse(record.path.exists())

    def test_publication_uses_bucket_owner_encryption_and_conditional_write(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, KIT_OPERATION_GUARD='environment/' + REFERENCE):
            now=datetime.datetime.now(datetime.timezone.utc); calls=[]
            def run(args, **kwargs):
                calls.append(args)
                return subprocess.CompletedProcess(args, 0, b'{"ETag":"retained"}', b'')
            record=InitializationRecord(types.SimpleNamespace(environment=REFERENCE, work=Path(folder).resolve(), now=lambda:now,
                expiry=now+datetime.timedelta(hours=1)), 'mosip', 'a'*64, run=run)
            record.path.write_text('{}'); record.publish(); record.publish()
            self.assertIn('--if-none-match', calls[0]); self.assertIn('--if-match', calls[1])
            self.assertIn('--expected-bucket-owner', calls[0]); self.assertIn('AES256', calls[0])


class FreshStorage(unittest.TestCase):
    def test_old_namespace_or_released_volume_prevents_initialization(self):
        for namespace, volumes in [(b'{}', []), (b'', [{'spec': {'claimRef': {'namespace':'keycloak'}}}])]:
            adapter=FirstRun.__new__(FirstRun); adapter.stage='platform'; adapter.identity=lambda:None
            adapter.schemas=types.SimpleNamespace(prove_fresh=lambda:True)
            adapter.kube=types.SimpleNamespace(call=lambda *a:namespace, obj=lambda *a:{'items':volumes})
            with self.assertRaises(ValueError): adapter.prove_fresh()


if __name__ == '__main__': unittest.main()


class EgressProbe(unittest.TestCase):
    def test_exact_locked_image_probe_cleans_up_after_timeout(self):
        for fail in (False, True):
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as folder:
                adapter=FirstRun.__new__(FirstRun); calls=[]
                def invoke(*args, **kwargs):
                    if fail: raise RuntimeError('probe timeout')
                adapter.commands=types.SimpleNamespace(environment=REFERENCE, work=Path(folder).resolve(),invoke=invoke)
                adapter.lock={'reference_image_manifests':[{'repository':'rancher/shell','tag_or_digest':'v0.1.23',
                    'registry':'docker.io','linux_amd64_digest':'sha256:'+'a'*64}]}
                adapter.kube=types.SimpleNamespace(kubectl='kubectl',kubeconfigs={'main':{'path':'/private/config'}},
                    call=lambda cluster,args:calls.append(args),
                    obj=lambda *args:{'metadata':{'uid':'probe-uid'}})
                adapter.read=lambda *args:None
                if fail:
                    with self.assertRaises(RuntimeError): adapter.egress('main')
                else: adapter.egress('main')
                pod=json.loads((Path(folder)/'main-egress.json').read_bytes())
                self.assertIn('@sha256:',pod['spec']['containers'][0]['image'])
                self.assertFalse(pod['spec']['automountServiceAccountToken'])
                self.assertEqual(calls[-1][0],'delete')


class GeneratedImages(unittest.TestCase):
    def test_unpinned_generated_workload_blocks_the_handoff(self):
        adapter=FirstRun.__new__(FirstRun)
        adapter.lock={'reference_image_manifests':[],'foundation_vendor_image_manifests':[],'resolved_config_data_sources':[]}
        adapter.kube=types.SimpleNamespace(obj=lambda *args:{'items':[{'apiVersion':'apps/v1','kind':'Deployment',
            'metadata':{'namespace':'cattle-system','name':'generated'},
            'spec':{'template':{'spec':{'containers':[{'name':'agent','image':'rancher/fleet:latest'}]}}}}]})
        with patch('reference_first_run.time.sleep'), self.assertRaises(ValueError): adapter.generated_images()

class TransportReconnect(unittest.TestCase):
    def test_both_deployment_uids_are_checked_before_any_restart(self):
        for wrong in (False,True):
            with self.subTest(wrong=wrong), tempfile.TemporaryDirectory() as folder:
                adapter=FirstRun.__new__(FirstRun);calls=[];work=Path(folder)
                adapter.commands=types.SimpleNamespace(environment=REFERENCE, work=work,invoke=lambda *a,**kw:None)
                adapter.config={'restart_server_uid':'observ-uid','restart_agent_uid':'main-uid'}
                adapter.refresh_rancher_runtime=lambda **kwargs:None
                adapter.inspect_rancher=lambda:(work/'rancher-cluster-status.json').write_text('{"state":"unavailable"}')
                adapter.verify_rancher=lambda:{'verified':True};adapter.read=lambda *args:None
                adapter.read_rancher_agent=lambda:{'spec':{'template':{'spec':{'containers':[{'env':[{'name':'CATTLE_FEATURES','value':'multi-cluster-management-agent=true'}]}]}}}}
                adapter.kube=types.SimpleNamespace(kubectl='kubectl',kubeconfigs={c:{'path':'/'+c} for c in ('main','observ')},
                    obj=lambda cluster,args:{'metadata':{'uid':'observ-uid' if cluster=='observ' else 'wrong' if wrong else 'main-uid'}},
                    call=lambda cluster,args:calls.append((cluster,args)))
                if wrong:
                    with self.assertRaises(ValueError):adapter.reconnect_rancher_agent()
                    self.assertEqual(calls,[])
                else:
                    self.assertTrue(adapter.reconnect_rancher_agent()['verified'])
                    self.assertEqual([c for c,args in calls],['observ','main'])
                    self.assertTrue(all(args[:2]==['rollout','restart'] for c,args in calls))

class AgentFeatureRecovery(unittest.TestCase):
    def test_removed_features_restore_controller_values_without_restarts(self):
        from test_rancher_agent_ownership import agent
        with tempfile.TemporaryDirectory() as folder:
            adapter=FirstRun.__new__(FirstRun); work=Path(folder); reads=[]
            adapter.commands=types.SimpleNamespace(environment=REFERENCE, work=work)
            adapter.config={'restart_agent_uid':'main-uid','restart_server_uid':'observ-uid','token':{},'registration':{}}
            adapter.refresh_rancher_runtime=lambda **kwargs:None
            adapter.inspect_rancher=lambda:(work/'rancher-cluster-status.json').write_text('{"state":"unavailable"}')
            adapter.read=lambda _:b'private-token';adapter.obj=lambda _:{'cluster_id':'c-fixture'}
            adapter.http=object();adapter.verify_rancher=lambda:{'verified':True}
            def read_agent():
                reads.append(True)
                return agent(enabled=len(reads)>=3)
            adapter.read_rancher_agent=read_agent
            adapter.kube=types.SimpleNamespace(call=lambda *args:self.fail('unexpected restart or apply'))
            with patch('reference_first_run.rancher_integration.recover_agent_features') as recover, patch('reference_first_run.time.sleep') as sleep:
                self.assertTrue(adapter.reconnect_rancher_agent()['verified'])
            recover.assert_called_once(); self.assertEqual(sleep.call_count,1)

    def test_changed_uid_denies_feature_recovery_before_any_write(self):
        from test_rancher_agent_ownership import agent
        with tempfile.TemporaryDirectory() as folder:
            adapter=FirstRun.__new__(FirstRun);work=Path(folder)
            adapter.commands=types.SimpleNamespace(environment=REFERENCE, work=work);adapter.config={'restart_agent_uid':'other-uid'}
            adapter.refresh_rancher_runtime=lambda **kwargs:None
            adapter.inspect_rancher=lambda:(work/'rancher-cluster-status.json').write_text('{"state":"unavailable"}')
            adapter.read_rancher_agent=lambda:agent(False)
            with patch('reference_first_run.rancher_integration.recover_agent_features') as recover:
                with self.assertRaisesRegex(ValueError,'identity changed'):adapter.reconnect_rancher_agent()
            recover.assert_not_called()

    def test_feature_only_recovery_never_falls_back_to_transport_restart(self):
        from test_rancher_agent_ownership import agent
        with tempfile.TemporaryDirectory() as folder:
            adapter=FirstRun.__new__(FirstRun);work=Path(folder)
            adapter.commands=types.SimpleNamespace(environment=REFERENCE, work=work);adapter.config={'agent_features_only':True}
            adapter.refresh_rancher_runtime=lambda **kwargs:None
            adapter.inspect_rancher=lambda:(work/'rancher-cluster-status.json').write_text('{"state":"unavailable"}')
            adapter.read_rancher_agent=lambda:agent()
            adapter.kube=types.SimpleNamespace(call=lambda *args:self.fail('unexpected restart'))
            with self.assertRaisesRegex(ValueError,'will not restart'):adapter.reconnect_rancher_agent()

class UnstartedPlatformRecovery(unittest.TestCase):
    def fixture(self):
        adapter=FirstRun.__new__(FirstRun);adapter.prove_fresh=lambda:True
        adapter.kube=types.SimpleNamespace(obj=lambda *args:{'items':[]})
        rows=[{'mode':'managed','type':'helm_release','address':'module.reference[0].module.external[0].module.'+name+'.helm_release.external',
               'change':{'actions':['create'],'before':None,'after':{'name':release}}}
              for name,release in [('postgres_init','postgres-init'),('keycloak','keycloak'),('keycloak_init','keycloak-init')]]
        self.applied=[]
        plan=types.SimpleNamespace(verify_binary=lambda _: {'resource_changes':rows},apply=self.applied.append)
        return adapter,plan,rows
    def test_only_proven_unstarted_owners_can_be_created(self):
        adapter,plan,rows=self.fixture();adapter.recover_platform_before_initialization(plan)
        self.assertEqual(self.applied,['platform-unstarted-initializers'])
    def test_existing_initializer_or_database_prevents_apply(self):
        for failure in ['existing-owner','existing-job','not-fresh']:
            adapter,plan,rows=self.fixture()
            if failure=='existing-owner':rows[0]['change']['actions']=['no-op']
            elif failure=='existing-job':adapter.kube.obj=lambda *args:{'items':[{'metadata':{'namespace':'postgres'}}]}
            else:adapter.prove_fresh=lambda:False
            with self.assertRaises(ValueError):adapter.recover_platform_before_initialization(plan)
            self.assertEqual(self.applied,[])

    def test_only_exact_non_initializer_mesh_owner_can_be_updated(self):
        for address, release, actions, accepted in [
                ('module.reference[0].module.prerequisites[0].module.mesh.helm_release.manifests', 'kit-istio-mesh', ['update'], True),
                ('module.reference[0].module.observation.helm_release.rancher', 'rancher', ['update'], False),
                ('module.reference[0].module.prerequisites[0].module.mesh.helm_release.manifests', 'other', ['update'], False),
                ('module.reference[0].module.prerequisites[0].module.mesh.helm_release.manifests', 'kit-istio-mesh', ['delete', 'create'], False)]:
            adapter, plan, rows = self.fixture()
            rows.append({'address': address, 'type': 'helm_release', 'change': {'actions': actions,
                'before': {'name': release}, 'after': {'name': release}}})
            if accepted:
                adapter.recover_platform_before_initialization(plan)
                self.assertEqual(len(self.applied), 1)
            else:
                with self.assertRaises(ValueError): adapter.recover_platform_before_initialization(plan)
                self.assertEqual(self.applied, [])

class UnstartedMosipRecovery(unittest.TestCase):
    def fixture(self):
        adapter=FirstRun.__new__(FirstRun);adapter.stage='mosip';adapter.prove_fresh=lambda:True
        adapter.kube=types.SimpleNamespace(obj=lambda *args:{'items':[]})
        rows=[{'mode':'managed','type':'helm_release','address':'module.applications[0].module.masterdata_loader.helm_release.app',
               'change':{'actions':['create'],'before':None,'after':{'name':'masterdata-loader'}}},
              {'mode':'managed','type':'kubernetes_namespace_v1','address':'module.applications[0].kubernetes_namespace_v1.application["config-server"]',
               'change':{'actions':['no-op'],'after':{'metadata':[{'name':'config-server'}]}}}]
        self.applied=[];plan=types.SimpleNamespace(verify_binary=lambda _: {'resource_changes':rows},apply=self.applied.append)
        return adapter,plan,rows
    def test_only_proven_unstarted_masterdata_can_resume(self):
        adapter,plan,rows=self.fixture();adapter.recover_mosip_before_initialization(plan)
        self.assertEqual(self.applied,['mosip-unstarted-initializer'])
    def test_only_the_empty_database_interface_copy_can_be_repaired(self):
        adapter,plan,rows=self.fixture()
        rows.append({'mode':'managed','type':'kubernetes_config_map_v1',
            'address':'module.applications[0].module.config_copies.kubernetes_config_map_v1.target["ConfigMap/config-server/postgres-setup-config"]',
            'change':{'actions':['update'],'before':{'data':{}},'after':{'data':{
                'mosip-database-hostname-override':'postgres.sandboxkit.sandbox.fixture.invalid',
                'mosip-database-port-override':'5433'}}}})
        adapter.recover_mosip_before_initialization(plan)
        self.assertEqual(self.applied,['mosip-unstarted-initializer'])
        rows[-1]['change']['after']['data']['unexpected']='value';self.applied.clear()
        with self.assertRaises(ValueError):adapter.recover_mosip_before_initialization(plan)
        self.assertEqual(self.applied,[])

    def completion(self):
        adapter=FirstRun.__new__(FirstRun);adapter.stage='mosip'
        directory=tempfile.TemporaryDirectory();self.addCleanup(directory.cleanup)
        adapter.commands=types.SimpleNamespace(environment=REFERENCE, work=Path(directory.name))
        self.deleted=[]
        cluster={('secrets','regproc'):[{'type':'helm.sh/release.v1','metadata':{'name':'sh.helm.release.v1.regproc-group1.v1'}}],
                 ('jobs','regproc'):[{'metadata':{'name':'regproc-group1-init','annotations':{
                     'meta.helm.sh/release-name':'regproc-group1','meta.helm.sh/release-namespace':'regproc'}}},
                     {'metadata':{'name':'other','annotations':{'meta.helm.sh/release-name':'other'}}}]}
        def obj(cluster_name,args):return {'items':cluster.get((args[1],args[3]),[])}
        def call(cluster_name,args):
            if args[0]=='delete':self.deleted.append(args[1:4]);return ''
            return json.dumps({'metadata':{'labels':{'created-by-sandbox-kit':'true','sandbox-kit-environment':REFERENCE + '-sandbox-kit'}}}) if args[4]=='global' else ''
        adapter.kube=types.SimpleNamespace(obj=obj,call=call)
        adapter.refresh_keymanager_after_keygen=lambda:None
        rows=[{'mode':'managed','type':'helm_release','address':'module.applications[0].module.masterdata_loader.helm_release.app',
               'change':{'actions':['no-op'],'before':{'name':'masterdata-loader'},'after':{'name':'masterdata-loader'}}},
              {'mode':'managed','type':'helm_release','address':'module.applications[0].module.regproc_group1.helm_release.application',
               'change':{'actions':['create'],'before':None,'after':{'name':'regproc-group1','namespace':'regproc'}}},
              {'mode':'managed','type':'kubernetes_config_map_v1','address':'module.applications[0].module.resident_copies.kubernetes_config_map_v1.target["ConfigMap/resident/global"]',
               'change':{'actions':['create'],'before':None,'after':{'metadata':[{'name':'global','namespace':'resident'}]}}}]
        self.applied=[];plan=types.SimpleNamespace(verify_binary=lambda _:{'resource_changes':rows},apply=self.applied.append)
        return adapter,plan,rows

    def test_completion_clears_only_orphaned_planned_creates(self):
        adapter,plan,rows=self.completion();adapter.complete_mosip_after_initializer(plan)
        self.assertEqual(self.applied,['mosip-completion'])
        self.assertEqual(self.deleted,[['secret','-n','regproc'],['job','-n','regproc'],['configmap','-n','resident']])
        removed=json.loads((adapter.commands.work/'mosip-completion-removed.json').read_text())
        self.assertEqual(removed,['Secret/regproc/sh.helm.release.v1.regproc-group1.v1','Job/regproc/regproc-group1-init','configmap/resident/global'])

    def test_completion_recreates_a_missing_job_gate_and_leaves_the_initializer_it_watches(self):
        adapter,plan,rows=self.completion()
        rows[1]={'mode':'managed','type':'helm_release','address':'module.applications[0].module.wait_ida_keygen.helm_release.gate',
                 'change':{'actions':['create'],'before':None,'after':{'name':'kit-wait-ida-keygen','namespace':'ida'}}}
        jobs=[{'metadata':{'name':'ida-keygen','annotations':{'meta.helm.sh/release-name':'ida-keygen','meta.helm.sh/release-namespace':'ida'}}},   # the watched Job
              {'metadata':{'name':'kit-wait-ida-keygen','annotations':{'helm.sh/hook':'post-install,post-upgrade'}}}]                              # a failed gate's hook
        records=[{'type':'helm.sh/release.v1','metadata':{'name':'sh.helm.release.v1.kit-wait-ida-keygen.v1'}}]
        adapter.kube.obj=lambda cluster,args:{'items':{('secrets','ida'):records,('jobs','ida'):jobs}.get((args[1],args[3]),[])}
        adapter.complete_mosip_after_initializer(plan)
        self.assertEqual(self.applied,['mosip-completion'])
        # only the interrupted gate's own release record goes; the initializer stays, and Helm replaces the gate's hook Job itself (before-hook-creation)
        self.assertEqual([d for d in self.deleted if d[0] in ('job','secret')],[['secret','-n','ida']])

    def test_a_gate_failure_before_the_masterdata_loader_has_no_completion_recovery(self):
        adapter,plan,rows=self.completion()
        rows[0]['change']['actions']=['create']                          # the kernel-keygen gate comes before the masterdata owner exists
        with self.assertRaisesRegex(ValueError,'initializer owner'):adapter.complete_mosip_after_initializer(plan)
        self.assertEqual((self.applied,self.deleted),([],[]))

    def test_a_converged_completion_applies_and_removes_nothing_and_leaves_the_verification_to_prove_the_outcome(self):
        adapter,plan,rows=self.completion()
        for row in rows[1:]:row['change']['actions']=['no-op']                     # every create already exists: only the verification is outstanding
        self.assertIsNone(adapter.complete_mosip_after_initializer(plan))
        self.assertEqual((self.applied,self.deleted),([],[]))
        self.assertEqual(json.loads((adapter.commands.work/'mosip-completion-removed.json').read_text()),[])
        self.assertEqual(json.loads((adapter.commands.work/'mosip-completion-converged.json').read_text()),{'creates':0,'unchanged':3})
        for failure in ('initializer-changed','update'):                            # the safety checks that come first still refuse a converged-looking plan
            adapter,plan,rows=self.completion()
            for row in rows[1:]:row['change']['actions']=['no-op']
            if failure=='initializer-changed':rows[0]['change']['actions']=['update']
            else:rows[1]['change']['actions']=['update']
            with self.subTest(failure=failure),self.assertRaises(ValueError):adapter.complete_mosip_after_initializer(plan)
            self.assertEqual(self.applied,[])

    def test_keymanager_restarts_only_when_it_started_before_keygen_completed(self):
        for started,expected in (('2026-11-10T23:03:00Z',True),('2026-11-10T23:06:00Z',False)):
            adapter,plan,rows=self.completion()
            calls=[]
            objects={('job','kernel-keygen'):{'status':{'completionTime':'2026-11-10T23:05:10Z'}},
                     ('deployment','keymanager'):{'spec':{'selector':{'matchLabels':{'app':'keymanager'}}}}}
            def obj(cluster,args):
                if args[1]=='pods':return {'items':[{'status':{'startTime':started}}]}
                return objects[(args[1],args[2])]
            adapter.kube=types.SimpleNamespace(obj=obj,call=lambda c,a:calls.append(a),kubectl='/k',kubeconfigs={'main':{'path':'/main'}})
            adapter.commands.invoke=lambda phase,argv,timeout=None:calls.append(argv)
            record=FirstRun.refresh_keymanager_after_keygen(adapter)
            self.assertEqual(record['restarted'],expected)
            self.assertEqual(bool(calls),expected)

    def test_watcher_keeps_not_ready_pod_status_and_logs(self):
        adapter,plan,rows=self.completion()
        pods={'items':[{'metadata':{'name':'ready'},'status':{'containerStatuses':[{'name':'c','ready':True}]}},
                       {'metadata':{'name':'waiting'},'status':{'initContainerStatuses':[{'name':'init','ready':False}],
                                                                 'containerStatuses':[{'name':'c','ready':False}]}}]}
        def call(cluster,args):
            if args[0]=='logs' and args[-2]=='c':raise RuntimeError('not started')
            return b'log' if args[0]=='logs' else b'events'
        adapter.kube=types.SimpleNamespace(obj=lambda c,a:pods,call=call)
        stop=types.SimpleNamespace(calls=0)
        def wait(_):
            stop.calls+=1;return stop.calls>1
        stop.wait=wait
        adapter.watch_pending(['files'],stop,interval=0)
        names=sorted(p.name for p in (adapter.commands.work/'mosip-completion-watch').iterdir())
        self.assertEqual(names,['01-files-events.txt','01-files-waiting-init.log','01-files-waiting.status.json','01-keymanager-jobs.txt','01-keymanager.log'])

    def test_completion_rejects_initializer_changes_updates_and_foreign_copies(self):
        for failure in ('initializer-create','update','foreign-copy','other-type'):
            adapter,plan,rows=self.completion()
            if failure=='initializer-create':rows[0]['change']['actions']=['create']
            elif failure=='update':rows[1]['change']['actions']=['update']
            elif failure=='foreign-copy':adapter.kube.call=lambda c,args:json.dumps({'metadata':{'labels':{}}}) if args[0]=='get' else ''
            else:rows[1]['type']='kubernetes_job_v1'
            with self.subTest(failure=failure),self.assertRaises(ValueError):adapter.complete_mosip_after_initializer(plan)
            self.assertEqual(self.applied,[])

    def test_initialized_data_existing_jobs_or_other_updates_are_rejected(self):
        for failure in ('existing-owner','existing-job','not-fresh','unrelated-update'):
            adapter,plan,rows=self.fixture()
            if failure=='existing-owner':rows[0]['change']['actions']=['no-op']
            elif failure=='existing-job':adapter.kube.obj=lambda *args:{'items':[{'metadata':{'namespace':'config-server'}}]}
            elif failure=='not-fresh':adapter.prove_fresh=lambda:False
            else:rows[1]['change']['actions']=['update']
            with self.subTest(failure=failure),self.assertRaises(ValueError):adapter.recover_mosip_before_initialization(plan)
            self.assertEqual(self.applied,[])


class PlatformInitializerWait(unittest.TestCase):
    """The platform verification reads the databases and the realm, so it waits for the Jobs that write them (a first install does not)."""
    def run_wait(self, *rounds, seconds=100):
        adapter = FirstRun.__new__(FirstRun)
        reads, clock = [], {'now': 0}
        def obj(cluster, args):
            self.assertEqual((cluster, args), ('main', ['get', 'jobs', '-A']))
            reads.append(1)
            return {'items': rounds[min(len(reads), len(rounds)) - 1]}
        adapter.kube = types.SimpleNamespace(obj=obj)
        adapter.wait_platform_initializers(seconds=seconds, interval=10, clock=lambda: clock['now'], sleep=lambda s: clock.__setitem__('now', clock['now'] + s))
        return len(reads)

    @staticmethod
    def job(namespace, name, succeeded=0, failed=False):
        status = {'succeeded': succeeded} if succeeded else {}
        if failed:
            status['conditions'] = [{'type': 'Failed', 'status': 'True'}]
        return {'metadata': {'namespace': namespace, 'name': name}, 'status': status}

    def test_it_returns_at_once_for_completed_jobs_and_ignores_other_namespaces(self):
        done = [self.job('postgres', 'db-a', 1), self.job('keycloak', 'keycloak-init', 1), self.job('istio-system', 'other', failed=True)]
        self.assertEqual(self.run_wait(done), 1)

    def test_it_waits_for_a_job_that_is_still_running_or_not_there_yet(self):
        done = [self.job('postgres', 'db-a', 1), self.job('keycloak', 'keycloak-init', 1)]
        self.assertEqual(self.run_wait([self.job('postgres', 'db-a', 1)], [self.job('postgres', 'db-a'), self.job('keycloak', 'keycloak-init', 1)], done), 3)

    def test_a_failed_job_stops_at_once_and_an_unfinished_one_at_the_limit(self):
        with self.assertRaisesRegex(ValueError, 'failed: postgres/db-a'):
            self.run_wait([self.job('postgres', 'db-a', failed=True), self.job('keycloak', 'keycloak-init', 1)])
        with self.assertRaisesRegex(ValueError, 'did not succeed in 30 seconds: keycloak/keycloak-init'):
            self.run_wait([self.job('postgres', 'db-a', 1), self.job('keycloak', 'keycloak-init')], seconds=30)
        with self.assertRaisesRegex(ValueError, 'no Job yet'):
            self.run_wait([], seconds=10)

    def test_a_failed_read_is_tried_again_until_the_same_limit(self):
        done = [self.job('postgres', 'db-a', 1), self.job('keycloak', 'keycloak-init', 1)]
        calls = []
        adapter, clock = FirstRun.__new__(FirstRun), {'now': 0}

        def obj(cluster, args):
            calls.append(1)
            if len(calls) < 3:
                raise RuntimeError('api unavailable')
            return {'items': done}
        adapter.kube = types.SimpleNamespace(obj=obj)
        tick = {'clock': lambda: clock['now'], 'sleep': lambda s: clock.__setitem__('now', clock['now'] + s)}
        adapter.wait_platform_initializers(seconds=100, interval=10, **tick)
        self.assertEqual(len(calls), 3)
        adapter.kube = types.SimpleNamespace(obj=lambda *a: (_ for _ in ()).throw(RuntimeError('still down')))
        with self.assertRaisesRegex(ValueError, 'could not be read for 30 seconds: RuntimeError'):
            adapter.wait_platform_initializers(seconds=30, interval=10, **tick)

    def test_the_platform_verification_waits_before_it_reads_anything(self):
        adapter = FirstRun.__new__(FirstRun)
        adapter.stage, order = 'platform', []
        adapter.identity = lambda: None
        def waited():
            order.append('wait')
        def read():
            order.append('schemas')
            raise KeyError('stop here')
        adapter.wait_platform_initializers, adapter.schemas = waited, types.SimpleNamespace(verify=read)
        with self.assertRaises(KeyError):
            adapter.verify()
        self.assertEqual(order, ['wait', 'schemas'])


class MosipWorkloadVerification(unittest.TestCase):
    def test_verify_checks_main_and_observation_contracts_with_authenticated_uids(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); root.chmod(0o700)
            work = root / 'work'; work.mkdir(mode=0o700)
            resource = {'kind': 'Deployment', 'namespace': 'fixture', 'name': 'app', 'replicas': 1,
                        'images': ['fixture/app@sha256:' + 'a' * 64]}
            contracts = {
                'main': {'schema_version': 1, 'version': 'main-v', 'cluster': 'main',
                         'cluster_uid': 'uid-main', 'resources': [resource]},
                'observ': {'schema_version': 1, 'version': 'observ-v', 'cluster': 'observ',
                           'cluster_uid': 'REPLACE-WITH-LIVE-CLUSTER-UID', 'resources': [resource]},
            }
            records = {}
            for cluster, contract in contracts.items():
                path = root / (cluster + '-contract.json')
                raw = json.dumps(contract).encode(); path.write_bytes(raw); path.chmod(0o600)
                records[cluster] = {'path': str(path), 'sha256': digest(raw)}
            adapter = FirstRun.__new__(FirstRun)
            adapter.config = {'workload_contract': records['main'],
                              'observation_workload_contract': records['observ']}
            adapter.bound = {(str(Path(row['path']).absolute()), row['sha256']) for row in records.values()}
            adapter.commands = types.SimpleNamespace(work=work, environment=REFERENCE)
            adapter.kube = object()
            adapter.uids = {'main': 'uid-main', 'observ': 'uid-observ'}
            adapter.version = 'reviewed-version'
            adapter.masterdata = types.SimpleNamespace(verify=lambda: b'masterdata-report')
            seen, census = [], []

            class Release:
                def __init__(self, kube, path, sha256, convergence_seconds, evidence_path, kit_workloads=frozenset()):
                    self.contract = json.loads(Path(path).read_bytes())
                    self.sha256, self.evidence_path = sha256, evidence_path
                    seen.append((self.contract, self.sha256, evidence_path.name, convergence_seconds))
                    census.append((self.contract['cluster'], frozenset(kit_workloads)))
                def verify(self):
                    return json.dumps({'status': 'verified', 'workloads': [resource],
                                       'contract_sha256': self.sha256}).encode()

            with patch('reference_release.ReleaseCollector', Release):
                result = json.loads(adapter.verify_mosip())
            self.assertEqual([row[0]['cluster'] for row in seen], ['main', 'observ'])
            self.assertEqual(seen[0][0]['cluster_uid'], 'uid-main')
            self.assertEqual(seen[1][0]['cluster_uid'], 'uid-observ')
            self.assertEqual([row[2] for row in seen], ['mosip-workload-status.json', 'observation-workload-status.json'])
            self.assertTrue(all(row[3] == 1800 for row in seen))
            self.assertEqual(census, [('main', frozenset({('Deployment', 'admin', 'admin-proxy')})), ('observ', frozenset({('Deployment', 'cattle-system', 'rancher-webhook')}))])      # each cluster's reviewed set
            self.assertEqual(json.loads(Path(records['observ']['path']).read_bytes())['cluster_uid'],
                             'REPLACE-WITH-LIVE-CLUSTER-UID')
            self.assertEqual(result['workloads'], 2)
            self.assertEqual(adapter.workload_verification['workloads'], 2)
            self.assertTrue((work / 'mosip-workload-verification.json').is_file())
            self.assertFalse((work / 'observation-workload-contract.json').exists())


class HandoffLockLineage(unittest.TestCase):
    """Found live (chain-45256486141, 24 Nov): a fix to a source-pinned file changes the lock's own hash, and the held environment's stored handoff carries the old one."""
    CURRENT, SETUP, GENERATION = 'a' * 64, 'e' * 64, 'c' * 64
    UIDS = {'main': 'uid-main', 'observ': 'uid-observ'}

    def lock(self, *entries):
        return {'reference_execution_preparation': {'handoff_lock_lineage': list(entries)}}

    def entry(self, lock_sha256=None, generation=None):
        return {'lock_sha256': lock_sha256 or self.SETUP, 'generation': generation or self.GENERATION}

    def handoff(self, **changes):
        value = {'cluster_uids': dict(self.UIDS), 'lock_sha256': self.SETUP, 'saml_configuration_verified': True, 'rancher_cluster_active': True, 'generated_images_verified': True}
        value.update(changes)
        return value

    DEFAULT = object()

    def acceptable(self, handoff, lock=DEFAULT):
        return handoff_acceptable(handoff, self.UIDS, self.CURRENT, self.lock(self.entry()) if lock is self.DEFAULT else lock, self.GENERATION)

    def test_the_current_lock_is_accepted_and_a_predecessor_only_when_listed_for_this_generation(self):
        self.assertTrue(self.acceptable(self.handoff(lock_sha256=self.CURRENT), self.lock()))
        self.assertTrue(self.acceptable(self.handoff()))
        self.assertFalse(self.acceptable(self.handoff(), self.lock()))                                          # not listed
        self.assertFalse(self.acceptable(self.handoff(lock_sha256='b' * 64)))                                   # unrelated lock
        self.assertFalse(self.acceptable(self.handoff(lock_sha256='E' + 'e' * 63)))                             # altered by one character
        self.assertFalse(self.acceptable(self.handoff(lock_sha256='e' * 63)))
        self.assertFalse(self.acceptable(self.handoff(), self.lock(self.entry(lock_sha256='e' * 63 + 'f'))))    # the entry altered instead
        self.assertFalse(self.acceptable(self.handoff(), self.lock(self.entry(generation='d' * 64))))           # listed for another environment's clusters
        self.assertFalse(handoff_lock_accepted(self.handoff(), self.CURRENT, self.lock(self.entry()), 'd' * 64))  # this stage's generation differs
        self.assertFalse(handoff_lock_accepted(self.handoff(), self.CURRENT, self.lock(self.entry()), None))

    def test_every_other_handoff_check_still_applies_to_a_listed_predecessor(self):
        self.assertFalse(self.acceptable(self.handoff(cluster_uids={'main': 'x', 'observ': 'uid-observ'})))
        for field in ('saml_configuration_verified', 'rancher_cluster_active', 'generated_images_verified'):
            self.assertFalse(self.acceptable(self.handoff(**{field: False})), field)
            self.assertFalse(self.acceptable(self.handoff(**{field: 'yes'})), field)
        self.assertFalse(self.acceptable(None))
        self.assertFalse(self.acceptable({}))

    def test_malformed_lineage_is_never_accepted(self):
        for bad in (None, 'e' * 64, ['e' * 64], [{'lock_sha256': 'e' * 64}], [{'lock_sha256': 'e' * 64, 'generation': 'c' * 64, 'extra': 1}], {'lock_sha256': 'e' * 64, 'generation': 'c' * 64}):
            lock = {'reference_execution_preparation': {'handoff_lock_lineage': bad}}
            self.assertFalse(self.acceptable(self.handoff(), lock), repr(bad))
        for lock in (None, {}, {'reference_execution_preparation': None}):
            self.assertFalse(self.acceptable(self.handoff(), lock), repr(lock))

    def test_the_stage_refuses_through_the_same_predicate(self):
        source = (Path(__file__).resolve().parents[1] / 'scripts/operations/reference_first_run.py').read_text()
        self.assertIn("if not handoff_acceptable(handoff, self.uids, self.lock_record['sha256'], self.lock, self.generation):", source)

    def test_the_committed_lock_carries_no_temporary_handoff_lineage_for_the_normal_proof(self):
        import hashlib
        root = Path(__file__).resolve().parents[1]
        raw = (root / 'upstream-lock.json').read_bytes()
        self.assertNotIn('handoff_lock_lineage', json.loads(raw)['reference_execution_preparation'])
        sys.path.insert(0, str(root / 'scripts/operations'))
        import chain_authorization_dispatch as dispatch
        self.assertEqual(dispatch.temporary_handoff_lineage(root), [])
        self.assertEqual(json.loads((root / 'terraform/esignet-lock.json').read_text())['baseline_lock_sha256'], hashlib.sha256(raw).hexdigest())

"""Exercise the real stage dispatcher without Terraform or AWS credentials."""
from pathlib import Path
import sys
import json
import os
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock, patch
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from reference_stages import plan_stage, run_stages, prepare_bundle_tools, validate_stage_review_selection
from reference_runtime import digest
import subprocess


class PublicEntryPlanDispatch(unittest.TestCase):
    def test_create_and_cleanup_use_dedicated_validator(self):
        for action, change in [('smoke-create', 'create'), ('smoke-cleanup', 'delete'), ('prepare', 'create'),
                               ('publish', 'create'), ('unpublish', 'delete'), ('destroy', 'delete')]:
            with self.subTest(action=action), tempfile.TemporaryDirectory() as folder:
                work = Path(folder).resolve()
                tfvars = work / 'inputs.json'
                tfvars.write_bytes(b'{}')
                tfvars.chmod(0o600)
                address = 'module.public_entry[0].aws_lb.entry'
                plan = {'resource_changes': [{
                    'address': address, 'mode': 'managed', 'type': 'aws_lb',
                    'change': {'actions': [change]},
                }]}
                def terraform(label, args):
                    if label == 'capacity-plan':
                        (work / 'prepared.tfplan').write_bytes(b'plan')
                    return json.dumps(plan).encode()

                commands = SimpleNamespace(work=work, environment='sandboxkit', invoke=Mock(side_effect=terraform))
                review = {'public_entry_action': action, 'capacity_apply_allowed': False,
                          'bound_files': [], 'tfvars_path': str(tfvars), 'tfvars_sha256': digest(b'{}')}
                with patch('reference_capacity.validate_public_entry_review') as validate:
                    candidate = plan_stage('capacity', review, commands, 'prepared')['capacity']
                validate.assert_called_once_with(candidate, plan, {}, require_approved=False)
                self.assertEqual(candidate['allowed_addresses'], [address])


class StageReviewSelection(unittest.TestCase):
    def test_publication_workflow_connects_the_private_network_and_retains_host_inputs(self):
        workflow = (Path(__file__).resolve().parents[1] / '.github/workflows/sandbox-kit-reference-stages.yml').read_text()
        network = workflow.split('- name: Connect private cluster network', 1)[1].split('- name:', 1)[0]
        self.assertIn("inputs.final_action == 'publish-public-entry'", network)
        self.assertIn("steps.restore_review.outputs.private_entry == 'true'", network)
        self.assertIn("startsWith(inputs.recipe, 'public-entry-publish:')", network)
        self.assertIn('--file foundation-inventory.json', workflow)
        self.assertIn('--file host-handoff.json', workflow)
        self.assertIn('--file hosts/main.kubeconfig', workflow)

    def test_production_chains_require_the_correct_starting_review(self):
        ordinary = {'stages': {'capacity': {}}}
        published = {'stages': {'capacity': {'public_entry_action': 'publish', 'approved': True}}}
        for recipe in ('public-entry-publish', 'public-entry-destroy'):
            self.assertIsNone(validate_stage_review_selection(ordinary, 'public-entry', 'chain', recipe))
            with self.assertRaisesRegex(ValueError, 'ordinary capacity review'):
                validate_stage_review_selection(published, 'public-entry', 'chain', recipe)
        self.assertIsNone(validate_stage_review_selection(published, 'public-entry', 'chain', 'public-entry-unpublish'))
        with self.assertRaisesRegex(ValueError, 'approved publish review'):
            validate_stage_review_selection(ordinary, 'public-entry', 'chain', 'public-entry-unpublish')
        prepared = {'stages': {'capacity': {'public_entry_action': 'prepare', 'approved': True}}}
        self.assertIsNone(validate_stage_review_selection(ordinary, 'public-entry', 'prepare-review', 'public-entry-prepare:123'))
        self.assertIsNone(validate_stage_review_selection(prepared, 'public-entry', 'prepare-review', 'public-entry-publish:123'))
        self.assertIsNone(validate_stage_review_selection(published, 'public-entry', 'deploy'))
        with self.assertRaisesRegex(ValueError, 'approved previous phase'):
            validate_stage_review_selection(ordinary, 'public-entry', 'prepare-review', 'public-entry-publish:123')

    def test_public_entry_chain_starts_from_ordinary_capacity_review(self):
        ordinary = {'stages': {'capacity': {}}}
        self.assertIsNone(validate_stage_review_selection(ordinary, 'public-entry', 'chain', 'public-entry-smoke'))
        self.assertIsNone(validate_stage_review_selection(ordinary, 'public-entry', 'prepare-review', 'public-entry-smoke-create'))
        dedicated = {'stages': {'capacity': {'public_entry_action': 'smoke-create'}}}
        self.assertIsNone(validate_stage_review_selection(dedicated, 'public-entry', 'prepare-review', 'stage-execution:run'))
        approved_create = {'stages': {'capacity': {'public_entry_action': 'smoke-create', 'approved': True}}}
        self.assertIsNone(validate_stage_review_selection(approved_create, 'public-entry', 'prepare-review',
                                                          'public-entry-smoke-cleanup'))
        with self.assertRaisesRegex(ValueError, 'approved smoke-create review'):
            validate_stage_review_selection(dedicated, 'public-entry', 'prepare-review',
                                            'public-entry-smoke-cleanup')
        with self.assertRaisesRegex(ValueError, 'ordinary capacity review'):
            validate_stage_review_selection(dedicated, 'public-entry', 'chain', 'public-entry-smoke')
        with self.assertRaisesRegex(ValueError, 'smoke recipe'):
            validate_stage_review_selection(ordinary, 'public-entry', 'chain', 'other-recipe')
        with self.assertRaisesRegex(ValueError, 'ordinary capacity review'):
            validate_stage_review_selection(dedicated, 'public-entry', 'prepare-review', 'public-entry-smoke-create')

    def test_executable_public_entry_actions_require_dedicated_review(self):
        dedicated = {'stages': {'capacity': {'public_entry_action': 'smoke-create'}}}
        self.assertIsNone(validate_stage_review_selection(dedicated, 'public-entry', 'deploy'))
        with self.assertRaisesRegex(ValueError, 'Dedicated public-entry review'):
            validate_stage_review_selection({'stages': {'capacity': {}}}, 'public-entry', 'deploy')


class BundleTools(unittest.TestCase):
    def test_publication_tool_is_restored_only_after_its_digest_is_checked(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            tool = root / 'kubectl'
            tool.write_text('tool')
            tool.chmod(0o600)
            row = {'path': str(tool), 'sha256': digest(tool.read_bytes()), 'private': False}
            review = {'stages': {'capacity': {'bound_files': [row], 'public_entry_register': {'kubectl': str(tool)}}}}
            prepare_bundle_tools(review, root)
            self.assertEqual(tool.stat().st_mode & 0o777, 0o700)
            tool.chmod(0o600)
            tool.write_text('tampered')
            with self.assertRaises(ValueError):
                prepare_bundle_tools(review, root)
            self.assertEqual(tool.stat().st_mode & 0o777, 0o600)

    def review(self, tool):
        record = {'path': str(tool), 'sha256': digest(tool.read_bytes())}
        stage = {'bootstrap': {'kubernetes': {'kubectl': record}},
                 'bound_files': [dict(record, private=False)]}
        return {'stages': {'observation': stage}}

    def test_downloaded_tool_can_execute_after_hash_bound_restore(self):
        with tempfile.TemporaryDirectory() as temp:
            tool = Path(temp).resolve() / 'kubectl'
            tool.write_text('#!/bin/sh\nprintf restored-tool-ok')
            tool.chmod(0o600)
            prepare_bundle_tools(self.review(tool), Path(temp).resolve())
            self.assertEqual(tool.stat().st_mode & 0o777, 0o700)
            self.assertEqual(subprocess.check_output([str(tool)]), b'restored-tool-ok')

    def test_changed_or_unbound_tool_is_not_made_executable(self):
        with tempfile.TemporaryDirectory() as temp:
            tool = Path(temp).resolve() / 'kubectl'
            tool.write_text('original')
            tool.chmod(0o600)
            review = self.review(tool)
            tool.write_text('changed')
            with self.assertRaises(ValueError): prepare_bundle_tools(review, Path(temp).resolve())
            self.assertEqual(tool.stat().st_mode & 0o777, 0o600)
            review = self.review(tool)
            review['stages']['observation']['bound_files'] = []
            with self.assertRaises(ValueError): prepare_bundle_tools(review, Path(temp).resolve())
            self.assertEqual(tool.stat().st_mode & 0o777, 0o600)

    def test_no_permission_changes_outside_bundle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve() / 'bundle'
            root.mkdir()
            tool = Path(temp).resolve() / 'kubectl'
            tool.write_text('original')
            tool.chmod(0o600)
            with self.assertRaises(ValueError): prepare_bundle_tools(self.review(tool), root)
            with self.assertRaises(ValueError): prepare_bundle_tools(self.review(root / '..' / 'kubectl'), root)
            self.assertEqual(tool.stat().st_mode & 0o777, 0o600)


    def test_missing_non_tool_file_is_rejected_during_restore(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            record = {'path':str(root/'missing-input.json'),'sha256':'a'*64,'private':True}
            for stage in ('capacity', 'hosts', 'observation'):
                with self.assertRaisesRegex(ValueError, 'missing-input.json'):
                    prepare_bundle_tools({'stages':{stage:{'bound_files':[record]}}},root)


class Stages(unittest.TestCase):
    def setUp(self):
        self.calls = []

    def factory(self, commands, root, review):
        outer = self
        name = root.name
        class Plan:
            def verify_binary(self, phase):
                outer.calls.append(('check', name))
                if review.get('invalid'): raise ValueError('invalid plan')
                return {'resource_changes': review.get('changes', [])}
            def apply(self, phase):
                outer.calls.append(('apply', name))
                if review.get('fail'): raise RuntimeError('failed apply')
        return Plan()

    def run_action(self, action, stages):
        return run_stages(action, stages, None, self.factory)

    def test_preflight_all_before_apply_and_dependency_order(self):
        self.run_action('deploy', {'platform': {}, 'mosip': {}})
        self.assertEqual(self.calls, [('check', 'platform'), ('check', 'mosip'), ('apply', 'platform'), ('apply', 'mosip')])

    def test_invalid_later_plan_prevents_every_apply(self):
        with self.assertRaises(ValueError):
            self.run_action('deploy', {'platform': {}, 'mosip': {'invalid': True}})
        self.assertFalse(any(call[0] == 'apply' for call in self.calls))

    def test_failure_stops_dependents_without_unreviewed_destroy(self):
        with self.assertRaises(RuntimeError):
            self.run_action('deploy', {'platform': {'fail': True}, 'mosip': {}})
        self.assertNotIn(('apply', 'mosip'), self.calls)

    def test_cleanup_reversed_and_requires_disposal(self):
        self.run_action('cleanup', {'mosip': {'disposal': True}, 'platform': {'disposal': True}})
        self.assertEqual(self.calls[-2:], [('apply', 'mosip'), ('apply', 'platform')])
        with self.assertRaises(ValueError): self.run_action('cleanup', {'platform': {}})

    def test_unknown_or_reversed_stage_rejected(self):
        for stages in ({'machines': {}}, {'mosip': {}, 'platform': {}}, {}):
            with self.assertRaises(ValueError): self.run_action('verify', stages)

    def test_cleanup_cannot_delete_aws_owners(self):
        with self.assertRaises(ValueError):
            self.run_action('cleanup', {'platform': {'disposal': True, 'changes': [{'type': 'aws_instance'}]}})
        self.assertFalse(any(call[0] == 'apply' for call in self.calls))

    def test_hosts_verify_only_preflights_and_deploy_or_inspect_call_existing_cli(self):
        from unittest.mock import Mock, patch
        calls=[]
        commands=SimpleNamespace(environment='sandboxkit',invoke=lambda phase,args,**kwargs:calls.append((phase,args)))
        with patch('reference_stages.host_arguments',return_value=['existing-transport']):
            run_stages('verify',{'hosts':{}},commands)
            self.assertEqual(calls,[('hosts-preflight',['existing-transport'])])
            calls.clear()
            run_stages('deploy',{'hosts':{}},commands)
            self.assertEqual(calls[-1],('hosts-bootstrap',['existing-transport','--execute-reviewed-bootstrap']))
            run_stages('inspect',{'hosts':{}},commands)
            self.assertEqual(calls[-1],('hosts-inspection',['existing-transport','--inspect-reviewed-bootstrap']))
            with self.assertRaises(ValueError): run_stages('reapply',{'hosts':{}},commands)

    def inspect_reference(self, stage, environment='sandboxkit'):
        class Adapter:
            generation = 'gen-1'
            version = 'v1'
            def prove_fresh(self): pass
            def verify(self): pass
        review = {'approved': True, 'authorization_id': 'chain-1', 'capacity_apply_allowed': False, 'bound_files': [],
                  'bootstrap': {'kubernetes': {'kubectl': {}, 'kubeconfigs': {'main': {}, 'observ': {}}}}}
        calls = []
        commands = SimpleNamespace(environment=environment)
        outer = self
        class Plan:
            def __init__(self, review):
                self.review = review
            def verify_binary(self, phase):
                return {'resource_changes': [], 'variables': {'reference': {'value': {'stage': 'observation'}}}}
            def apply(self, phase):
                outer.calls.append(('apply', phase))
        with patch('reference_stages.initialize_stage', return_value={}), \
                patch('profile_snapshot.snapshot', lambda review, commands, plan, cluster='main': calls.append((plan, cluster)) or {'ok': True}):
            result = run_stages('inspect', {stage: review}, commands, lambda c, root, r: Plan(r), lambda *a: Adapter(), lambda *a: object(), plan_document={'x': 1})
        return result, calls

    def test_a_reference_inspection_writes_the_snapshot_of_the_stages_own_cluster_and_never_applies(self):
        for stage, cluster in (('observation', 'observ'), ('platform', 'main'), ('mosip', 'main')):
            with self.subTest(stage=stage):
                self.calls.clear()
                result, calls = self.inspect_reference(stage)
                self.assertEqual(calls, [(None, cluster)])                    # the other handoff is never read
                self.assertEqual(result['plan_comparison'], 'not_performed_for_the_reference_profile')
                self.assertFalse(any(call[0] == 'apply' for call in self.calls))

    def test_a_selection_inspection_still_takes_the_plan_comparison_snapshot_path(self):
        calls = []
        commands = SimpleNamespace(environment='hackathon-small')
        review = {'bootstrap': {'kubernetes': {'kubectl': {}, 'kubeconfigs': {'main': {}}}}}
        with patch('profile_snapshot.snapshot', lambda review, commands, plan, cluster='main': calls.append((plan, cluster)) or {'ok': True}):
            run_stages('inspect', {'mosip': review}, commands, self.factory, plan_document={'x': 1})
        self.assertEqual(calls, [({'x': 1}, 'main')])

    def test_verify_never_applies(self):
        self.run_action('verify', {'platform': {}})
        self.assertEqual(self.calls, [('check', 'platform')])

    def test_initializers_blocked_on_both_deploy_and_reapply(self):
        change = {'mode': 'managed', 'type': 'helm_release', 'address': 'helm_release.job',
                  'change': {'before': None, 'after': {'name': 'masterdata-loader'}, 'actions': ['create']}}
        for action in ('deploy', 'reapply'):
            with self.assertRaises(ValueError): self.run_action(action, {'mosip': {'changes': [change]}})
        self.assertFalse(any(call[0] == 'apply' for call in self.calls))


if __name__ == '__main__': unittest.main()


class ConnectedFirstRun(unittest.TestCase):
    def test_dispatcher_first_run_interruption_and_recovery(self):
        calls=[]; remote={}; interrupted=[True]
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, KIT_OPERATION_GUARD='environment/sandboxkit'):
            root=Path(folder).resolve(); root.chmod(0o700)
            def plan_factory(commands, path, review):
                class Plan:
                    def __init__(self): self.review=review
                    def verify_binary(self, phase): return {'resource_changes': []}
                    def apply(self, phase):
                        calls.append(('apply', path.name))
                        if interrupted[0]: raise RuntimeError('interrupted')
                return Plan()
            def adapter_factory(commands, name, review):
                return SimpleNamespace(version='source', generation='a'*64, prove_fresh=lambda:True,
                    verify=lambda:b'{"status":"verified","applied_version":"source"}')
            sequence=[0]
            def record_factory(commands, name, generation):
                sequence[0]+=1; path=root/(str(sequence[0])+'.json')
                class Record:
                    environment = 'sandboxkit'
                    stage=name
                    def __init__(self): self.path=path
                    def restore(self):
                        if name in remote: path.write_bytes(remote[name]); path.chmod(0o600)
                    def publish(self): remote[name]=path.read_bytes()
                return Record()
            stages={'platform': {'bootstrap':{}, 'tfvars_sha256':'a'*64}}
            # A nonempty bootstrap selects the concrete first-run branch.
            stages['platform']['bootstrap']={'runtime':'fixture'}
            def run(action):
                return run_stages(action, stages, None, plan_factory, adapter_factory, record_factory)
            with self.assertRaises(RuntimeError): run('deploy')
            self.assertEqual(json.loads(remote['platform'])['status'], 'started')
            with self.assertRaises(ValueError): run('deploy')
            interrupted[0]=False
            run('recover')
            self.assertEqual(calls, [('apply','platform')])
            self.assertEqual(json.loads(remote['platform'])['status'], 'verified')
            run('reapply')
            self.assertEqual(len(calls), 2)


class PlanPreparation(unittest.TestCase):
    def test_capacity_lifecycle_plan_is_digest_bound_and_has_no_terraform_changes(self):
        from reference_stages import prepare_plan
        from reference_runtime import digest
        from kit_machines import environment_vms
        environment = 'hackathon-small'
        groups = environment_vms('hackathon', 'small')
        hosts = {}
        retained = {}
        for index, (name, group) in enumerate(sorted(groups.items()), 1):
            instance = 'i-' + ('%017x' % index)
            disk_rows = {}
            volumes = []
            for disk_index, (disk_name, disk) in enumerate(sorted(group['data_disks'].items()), 1):
                volume = 'vol-' + ('%017x' % (index * 10 + disk_index))
                disk_rows[disk_name] = {'volume_id': volume, 'size_gib': disk['size_gib'],
                                        'encrypted': True, 'retained': True}
                volumes.append(volume)
            retained[instance] = volumes
            hosts[environment + '-' + name + '-1'] = {'id': instance, 'roles': group['roles'], 'instance_type': group['instance_type'],
                           'root_disk_gib': group['root_disk_gib'], 'public_ipv4': False,
                           'private_ip': '10.0.0.%d' % index, 'data_disks': disk_rows}
        inventory = {'vm_count': len(hosts), 'hosts': hosts}
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            root.chmod(0o700)
            path = root / 'foundation-inventory.json'
            raw = json.dumps(inventory).encode()
            path.write_bytes(raw)
            path.chmod(0o600)
            review = {'action': 'pause', 'capacity_apply_allowed': False, 'retained_volumes': retained,
                      'inventory': {'path': str(path), 'sha256': digest(raw)}}
            result = prepare_plan({'capacity': review}, SimpleNamespace(work=root, environment=environment))
            planned = result['capacity']
            document = json.loads((root / 'prepared-plan.json').read_bytes())
            self.assertEqual(document['kind'], 'sandbox-kit-capacity-lifecycle')
            self.assertEqual(document['expected_instance_state'], 'running')
            self.assertEqual(document['resource_changes'], [])
            self.assertFalse(planned['approved'])
            self.assertEqual(planned['plan_path'], str(root / 'prepared.tfplan'))
            self.assertEqual(planned['plan_json_path'], str(root / 'prepared-plan.json'))
            self.assertEqual(planned['plan_sha256'], digest((root / 'prepared.tfplan').read_bytes()))
            self.assertEqual(planned['plan_json_sha256'], planned['plan_sha256'])

    def test_shared_release_integration_targets_only_two_existing_releases(self):
        from reference_stages import prepare_plan
        from reference_runtime import digest
        from esignet_lifecycle import INTEGRATION_TARGETS
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); root.chmod(0o700)
            source = root/'variables.json'; source.write_text('{}'); source.chmod(0o600)
            calls = []
            plan = {'complete': False, 'applyable': True, 'resource_changes': [
                {'mode': 'managed', 'type': 'helm_release', 'address': address, 'change': {'actions': ['update']}}
                for address in sorted(INTEGRATION_TARGETS)], 'variables': {
                    'configuration': {'value': {'environment_id': 'sandboxkit', 'capabilities': {'esignet': {'enabled': True}}}},
                    'esignet': {'value': {'stage': 'storage', 'lock_path': 'locked'}}}}
            def invoke(phase, args):
                calls.append(args)
                if phase.endswith('-show'): return json.dumps(plan).encode()
                (root/'prepared.tfplan').write_bytes(b'binary-fixture'); return b''
            record = {'path': str(source), 'sha256': digest(source.read_bytes()), 'private': True}
            review = {'capacity_apply_allowed': False, 'bound_files': [record], 'tfvars_path': str(source),
                      'tfvars_sha256': record['sha256'], 'capability': {'name': 'esignet', 'phase': 'integration',
                      'integration_scope': 'shared_releases', 'lock': {'path': 'locked'}}}
            with patch('esignet_operation.Operation') as operation:
                operation.return_value.inspect.return_value = {'execution_allowed': True}
                result = prepare_plan({'mosip': review}, SimpleNamespace(work=root, invoke=invoke, environment='sandboxkit'))
            self.assertEqual([a for a in calls[0] if a.startswith('-target=')],
                             ['-target='+a for a in sorted(INTEGRATION_TARGETS)])
            self.assertFalse(result['mosip']['approved'])
            self.assertEqual(result['mosip']['plan_targets'], sorted(INTEGRATION_TARGETS))
            self.assertFalse(any('apply' in args for args in calls))

    def test_plan_only_proposes_review_never_approves_or_applies(self):
        from reference_stages import prepare_plan
        from reference_runtime import digest
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve(); root.chmod(0o700)
            source=root/'variables.json'; source.write_text('{}'); source.chmod(0o600)
            calls=[]
            def invoke(phase,args):
                calls.append(args)
                if phase.endswith('-show'):
                    return b'{"resource_changes":[{"mode":"managed","type":"helm_release","address":"helm_release.app","change":{"actions":["create"]}}]}'
                (root/'prepared.tfplan').write_bytes(b'actual-binary-fixture')
                return b''
            record={'path':str(source),'sha256':digest(source.read_bytes()),'private':True}
            result=prepare_plan({'platform':{'capacity_apply_allowed':False,'bound_files':[record],
                'tfvars_path':str(source),'tfvars_sha256':record['sha256']}},SimpleNamespace(work=root,invoke=invoke,environment='sandboxkit'))
            self.assertIs(result['platform']['approved'],False)
            self.assertEqual(result['platform']['allowed_addresses'],['helm_release.app'])
            self.assertEqual(result['platform']['apply_timeout_seconds'], 6000)
            self.assertFalse(any('apply' in args for args in calls))

    def test_non_initializer_edits_do_not_change_initialization_binding(self):
        from reference_first_run import initialization_inputs
        plan={'resource_changes':[{'mode':'managed','type':'helm_release','address':'helm_release.initializer',
            'change':{'actions':['no-op'],'after':{'name':'masterdata-loader','values':['source-values']}}},
            {'mode':'managed','type':'helm_release','address':'helm_release.app',
            'change':{'actions':['update'],'after':{'name':'app','values':['old']}}}]}
        original=initialization_inputs(plan)
        plan['resource_changes'][1]['change']['after']['values']=['new']
        self.assertEqual(original,initialization_inputs(plan))
        plan['resource_changes'][0]['change']['after']['values']=['new-loader']
        self.assertNotEqual(original,initialization_inputs(plan))


class CredentialLifetime(unittest.TestCase):
    def test_session_covers_job_and_diagnostics_refresh_on_failure(self):
        import re
        kit = Path(__file__).resolve().parents[1]
        workflow = (kit / '.github/workflows/sandbox-kit-reference-stages.yml').read_text().split('  reviewed-stage:', 1)[1]
        minutes = int(re.search(r'timeout-minutes: (\d+)', workflow)[1])
        durations = [int(value) for value in re.findall(r'role-duration-seconds: (\d+)', workflow)]
        self.assertEqual(len(durations), 2)
        for seconds in durations:
            self.assertGreater(seconds, minutes * 60)
        refresh = workflow.split('      - name: Refresh AWS session for private diagnostic retention', 1)[1]
        before_retention = refresh.split('      - name: Retain encrypted', 1)[0]
        self.assertIn('if: always()', before_retention)
        self.assertIn('unset-current-credentials: true', before_retention)
        bootstrap = (kit / 'terraform/bootstrap/main.tf').read_text()
        maximum = int(re.search(r'max_session_duration = startswith\(each.key, "env-"\) \? (\d+)', bootstrap)[1])
        self.assertGreaterEqual(maximum, max(durations))


class PlanTimeAdapterCheck(unittest.TestCase):
    """Found live (chain-45256486141, attempts 9 and 10): the adapter's file-bound refusals ran only in the apply job, after the single-use claim."""
    def setUp(self):
        import reference_stages
        self.rs = reference_stages
        self.built = []
        rs = self

        class Adapter:
            config = {'previous_initialization_record': {'path': 'previous.json', 'sha256': '0' * 64}}
            def __init__(self, binding): self.binding = binding
            def obj(self, record): return {'binding': self.binding}
        self.Adapter = Adapter

        def factory(binding=None, error=None):
            def build(commands, name, review):
                self.built.append(name)
                if error: raise error
                return Adapter(binding)
            return build
        self.factory = factory
        self.commands = SimpleNamespace(environment='sandboxkit')
        self.review = {'bootstrap': {'x': 1}}

    def check(self, name='mosip', review=None, commands=None, factory=None):
        return self.rs.precheck_adapter(name, self.review if review is None else review, commands or self.commands, {'resource_changes': []}, factory or self.factory())

    def test_a_reference_mosip_plan_builds_the_apply_adapter_before_anything_is_claimed(self):
        self.assertIsNotNone(self.check())
        self.assertEqual(self.built, ['mosip'])

    def test_a_refusal_the_adapter_would_make_fails_the_plan(self):
        with self.assertRaises(ValueError):
            self.check(factory=self.factory(error=ValueError('Main platform and MOSIP require the actual preceding Rancher handoff')))

    def test_only_the_reference_mosip_stage_is_checked(self):
        for name, review, environment in [('platform', self.review, 'sandboxkit'), ('capacity', self.review, 'sandboxkit'), ('mosip', {}, 'sandboxkit'),
                                          ('mosip', dict(self.review, disposal=True), 'sandboxkit'), ('mosip', dict(self.review, capability={'phase': 'x'}), 'sandboxkit'),
                                          ('mosip', self.review, 'hackathon-small')]:
            with self.subTest(stage=name, environment=environment, review=sorted(review)):
                self.built.clear()
                self.assertIsNone(self.check(name, review, SimpleNamespace(environment=environment)))
                self.assertEqual(self.built, [])

    def test_a_recovery_must_keep_the_initializer_inputs_and_environment_of_its_record(self):
        from unittest.mock import Mock, patch
        recovery = dict(self.review, mosip_completion_recovery=True)
        good = {'environment': 'sandboxkit', 'version': 'v', 'inputs_sha256': 'a' * 64}
        with patch.object(self.rs, 'initialization_inputs', return_value='a' * 64):
            self.assertIsNotNone(self.check(review=recovery, factory=self.factory(good)))
            for bad in (dict(good, inputs_sha256='b' * 64), dict(good, environment='other'), None, 'text', {}):
                with self.subTest(binding=bad), self.assertRaises(ValueError):
                    self.check(review=recovery, factory=self.factory(bad))
            # a first deploy has no retained record to compare with
            self.assertIsNotNone(self.check(factory=self.factory({'inputs_sha256': 'c' * 64})))

    def test_the_plan_runs_the_check_after_the_plan_is_validated_and_before_the_review_is_proposed(self):
        source = Path(self.rs.__file__).read_text()
        document = source.index("document.write_bytes(raw); document.chmod(0o600); output.chmod(0o600)\n    precheck_adapter(name, review, commands, plan)")
        self.assertLess(source.index("assert_plan(plan, addresses"), document)
        self.assertLess(document, source.index("candidate = dict(review, approved=False, allowed_addresses=addresses"))


class ReferenceLifecyclePlan(unittest.TestCase):
    """Found offline (24 Nov): the pause plan used the selection inventory verifier, which refuses the full-reference topology, so pause, resume and the journey could never run for sandboxkit."""
    def inventory(self):
        import reference_cluster
        prefix = reference_cluster._id()
        hosts, retained, number = {}, {}, 0
        for group, (count, roles) in reference_cluster.GROUPS.items():
            for index in range(1, count + 1):
                number += 1
                instance = 'i-' + ('%017x' % number)
                hosts['%s-%s-%d' % (prefix, group, index)] = {'id': instance, 'roles': sorted(roles), 'public_ipv4': False, 'private_ip': '10.0.%d.%d' % (number // 200, number % 200 + 1)}
                retained[instance] = []
        return prefix, {'vm_count': 11, 'hosts': hosts}, retained

    def plan(self, action, environment):
        from reference_stages import prepare_plan
        from reference_runtime import digest
        prefix, inventory, retained = self.inventory()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); root.chmod(0o700)
            path = root / 'foundation-inventory.json'
            raw = json.dumps(inventory).encode(); path.write_bytes(raw); path.chmod(0o600)
            review = {'action': action, 'capacity_apply_allowed': False, 'retained_volumes': retained, 'inventory': {'path': str(path), 'sha256': digest(raw)}}
            return prepare_plan({'capacity': review}, SimpleNamespace(work=root, environment=environment)), retained

    def test_a_pause_and_a_resume_plan_are_written_for_the_eleven_host_reference_topology(self):
        import reference_cluster
        for action, state in (('pause', 'running'), ('resume', 'stopped')):
            with self.subTest(action=action):
                result, retained = self.plan(action, reference_cluster._id())
                planned = result['capacity']
                self.assertEqual((planned['approved'], planned['allowed_addresses']), (False, []))
                self.assertEqual(len(retained), 11)

    def test_a_different_topology_is_still_refused_for_the_reference_profile(self):
        import reference_cluster
        from reference_stages import prepare_plan
        from reference_runtime import digest
        prefix, inventory, retained = self.inventory()
        inventory['hosts'].pop(sorted(inventory['hosts'])[0])
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); root.chmod(0o700)
            path = root / 'foundation-inventory.json'
            raw = json.dumps(inventory).encode(); path.write_bytes(raw); path.chmod(0o600)
            review = {'action': 'pause', 'capacity_apply_allowed': False, 'retained_volumes': retained, 'inventory': {'path': str(path), 'sha256': digest(raw)}}
            with self.assertRaises(ValueError):
                prepare_plan({'capacity': review}, SimpleNamespace(work=root, environment=reference_cluster._id()))

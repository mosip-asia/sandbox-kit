"""Credential snapshots, immutable review boundaries and local native preparation."""
import copy
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT/'scripts/implementation'), str(KIT/'scripts/operations')]
sys.path.insert(0, str(KIT / 'tests'))
from prepare_esignet_environment import CAPTCHA_ENV, CAPTCHA_TEST_KEYS, merge_properties, prepare
from esignet_preparation import preparation_sources, prepare_candidates
from esignet_operation import source_records
from reference_runtime import digest
from reference_stages import run_stages, prepare_plan
from collect_upstream_charts import yaml
from test_esignet import fixture


class CredentialSnapshot(unittest.TestCase):
    def pair(self):
        return dict(zip(CAPTCHA_ENV, ('fixture-site-issued-externally', 'fixture-secret-issued-externally')))

    def test_snapshot_reuses_seed_and_rejects_rotation_or_source_conflict(self):
        before = {'mosip.ida.client.secret': 'retained-ida'}
        snapshot = merge_properties(before, captcha_environment=self.pair())
        self.assertEqual(before, {'mosip.ida.client.secret': 'retained-ida'})
        self.assertEqual(merge_properties(snapshot, captcha_environment={}), snapshot)
        self.assertEqual(merge_properties(snapshot, captcha_environment=self.pair()), snapshot)
        changed = self.pair(); changed['ESIGNET_CAPTCHA_SECRET_KEY'] = 'different-secret'
        with self.assertRaisesRegex(ValueError, 'rotation review'):
            merge_properties(snapshot, captcha_environment=changed)
        with self.assertRaisesRegex(ValueError, 'Conflicting'):
            merge_properties(before, {'esignet.captcha.site.key': 'other'}, self.pair())

    def test_missing_partial_placeholder_and_public_test_keys_fail_without_echo(self):
        bad = [{}, {'ESIGNET_CAPTCHA_SITE_KEY': 'only-site'}]
        for value in (' ', 'secret\nvalue', 'null', 'placeholder', *CAPTCHA_TEST_KEYS):
            pair = self.pair(); pair['ESIGNET_CAPTCHA_SECRET_KEY'] = value; bad.append(pair)
        for environment in bad:
            with self.subTest(environment=list(environment)), self.assertRaises(ValueError) as caught:
                merge_properties({}, captcha_environment=environment)
            for value in environment.values():
                if len(value) > 5:
                    self.assertNotIn(value, str(caught.exception))

    def test_storage_only_and_disabled_compilation_do_not_require_keys(self):
        self.assertEqual(merge_properties({'mosip.ida.client.secret': 'retained'}),
                         {'mosip.ida.client.secret': 'retained'})
        from build_esignet_inputs import compile_esignet
        c, _, b, s, cache = fixture(); c['capabilities']['esignet']['enabled'] = False
        self.assertFalse(compile_esignet(c, {}, b, s, cache)['enabled'])

    def test_preparation_descriptor_cannot_reach_plan_apply_or_resume(self):
        stage = {'esignet_preparation': {}, 'approved': False, 'capacity_apply_allowed': False}
        for action in ('deploy', 'reapply', 'resume', 'verify'):
            with self.subTest(action=action), self.assertRaisesRegex(ValueError, 'separate prepare-esignet'):
                run_stages(action, {'mosip': stage}, None)
        with self.assertRaisesRegex(ValueError, 'exact snapshot'):
            prepare_plan({'mosip': stage}, None)
        with self.assertRaises(ValueError):
            prepare_candidates({'capacity': stage}, None, {})
        for key, value in [('approved', True), ('plan_path', 'already-reviewed-plan'), ('capability', {'name': 'esignet'})]:
            review = dict(stage); review[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                prepare_candidates({'mosip': review}, None, {})

    def test_workflow_limits_secret_access_to_preparation(self):
        workflow = yaml((KIT/'.github/workflows/sandbox-kit-reference-stages.yml').read_bytes())
        job = workflow['jobs']['reviewed-stage']
        self.assertNotIn('environment', job)
        steps = {s['name']: s for s in job['steps'] if 'name' in s}
        network = steps['Connect private cluster network']
        # Only cluster handoff review preparation reaches the private network.
        self.assertEqual(network['if'], "(inputs.action != 'prepare-esignet' && inputs.action != 'prepare-review' && inputs.action != 'approve-review' && inputs.action != 'reconcile-guard') || startsWith(inputs.recipe, 'cluster-handoff') || startsWith(inputs.recipe, 'teardown-handoff')")
        dispatch = steps['Initialize existing state backend and run guarded reviewed stage']
        for name in CAPTCHA_ENV:
            self.assertEqual(dispatch['env'][name], "${{ (inputs.action == 'prepare-esignet' || inputs.final_action == 'prepare-esignet' || inputs.final_action == 'fresh') && secrets."+name+" || '' }}")
        self.assertIn('"$ACTION" != prepare-esignet', dispatch['run'])
        # Only guard reconciliation reads the Actions API, to prove its owner run finished.
        self.assertEqual(dispatch['env']['GH_TOKEN'], "${{ inputs.action == 'reconcile-guard' && github.token || '' }}")
        self.assertEqual(workflow['on']['workflow_call']['inputs']['action']['type'], 'string')
        self.assertTrue(workflow['on']['workflow_call']['inputs']['action']['required'])
        self.assertIn('prepare-esignet', (KIT / 'scripts/operations/reference_stages.py').read_text())


@unittest.skipUnless(all((fixture()[4]/r['cache_filename']).is_file()
                        for p in ('upstream-lock.json', 'terraform/esignet-lock.json')
                        for r in json.loads((KIT/p).read_bytes())['charts']),
                     'Pinned native chart cache required')
class NativePreparation(unittest.TestCase):
    def test_hackathon_preparation_uses_selection_inputs_without_captcha_keys(self):
        from test_mosip_inputs import MosipInputs
        from kit_machines import contract_configuration
        import registered_config
        enabled = registered_config.patched(hackathon_small=registered_config.ESIGNET_ON)      # preparation applies only where eSignet is on
        enabled.start()
        self.addCleanup(enabled.stop)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); root.chmod(0o700)
            inputs = root/'inputs'; inputs.mkdir(mode=0o700)
            (inputs/'credentials').mkdir(mode=0o700)
            def put(path, value):
                path.write_text(json.dumps(value)); path.chmod(0o600)
            configuration = contract_configuration('hackathon-small')
            put(inputs/'terraform-configuration.json', configuration)
            put(inputs/'credentials/mosip.json', MosipInputs().fixture()[1])
            put(inputs/'credentials/external.json', {'dbuser_password': 'F'*48,
                'keycloak_client_secrets': {'mosip_ida_client_secret': 'F'*48}})
            put(inputs/'credentials/main.json', {'keycloak_admin_user': 'fixture',
                'keycloak_admin_password': 'F'*48})
            baseline = root/'baseline.json'
            put(baseline, {'configuration': configuration, 'selection': {'inputs': {}, 'lock_path': 'unchanged'}})
            result = prepare(inputs, baseline, root/'selected', fixture()[4], captcha_environment={})
            self.assertEqual(result['captcha_policy'], 'disabled')
            candidate = json.loads((root/'selected/integration.candidate.tfvars.json').read_bytes())
            self.assertIn('config-server', candidate['selection']['inputs'])
            self.assertIn('artifactory', candidate['selection']['inputs'])
            self.assertNotIn('applications', candidate)

    def test_bound_workflow_prepares_private_snapshot_and_reuses_it_without_secrets(self):
        from test_mosip_inputs import MosipInputs
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); root.chmod(0o700)
            inputs = root/'inputs'; inputs.mkdir(mode=0o700)
            (inputs/'credentials').mkdir(mode=0o700)
            def put(path, value):
                path.write_text(json.dumps(value)); path.chmod(0o600)
            from kit_environments import load as registered
            configuration = {'environment_id': 'sandboxkit', 'dns_suffix': registered()['dns']['dns_suffix'],      # the compiler accepts only the registered domain
                             'profile': 'rdi-reference', 'environment_vms': {'unchanged': {'count': 11}},
                             'shared_base_id': 'fixture', 'shared_vms': {}, 'shared_inventory_complete': False,
                             'tags': {}, 'workload_settings': {}}
            put(inputs/'terraform-configuration.json', configuration)
            put(inputs/'credentials/mosip.json', MosipInputs().fixture()[1])
            put(inputs/'credentials/external.json', {'dbuser_password': 'F'*48,
                'keycloak_client_secrets': {'mosip_ida_client_secret': 'F'*48}})
            put(inputs/'credentials/main.json', {'keycloak_admin_user': 'fixture', 'keycloak_admin_password': 'F'*48})
            baseline = root/'baseline.json'
            put(baseline, {'configuration': configuration, 'applications': {'inputs': {}, 'lock_path': 'unchanged'}})
            work = root/'work'; work.mkdir(mode=0o700)
            paths = {Path(r['path']) for r in source_records()} | preparation_sources()
            paths.update(p for p in inputs.rglob('*') if p.is_file()); paths.add(baseline)
            for p in ('upstream-lock.json', 'terraform/esignet-lock.json'):
                paths.update(fixture()[4]/r['cache_filename'] for r in json.loads((KIT/p).read_bytes())['charts'])
            bound = [{'path': str(p), 'sha256': digest(p.read_bytes()), 'private': p.is_relative_to(root)} for p in sorted(paths)]
            stage = {'approved': False, 'capacity_apply_allowed': False, 'bound_files': bound,
                     'esignet_preparation': {'input_root': str(inputs), 'baseline_tfvars': str(baseline), 'cache': str(fixture()[4])}}
            commands = SimpleNamespace(environment='sandboxkit', work=work)
            before = baseline.read_bytes()
            with patch('prepare_esignet_environment.compile_esignet', side_effect=AssertionError('must fail before chart compilation')):
                with self.assertRaisesRegex(ValueError, 'both eSignet CAPTCHA secrets'):
                    prepare_candidates({'mosip': stage}, commands, {})
            result = prepare_candidates({'mosip': stage}, commands, CredentialSnapshot().pair())
            self.assertTrue(result['bootstrap_inputs_complete']); self.assertFalse(result['approved'])
            self.assertFalse(result['cloud_calls']); self.assertEqual(baseline.read_bytes(), before)
            output = work/'esignet-inputs'; seed = output/'credentials.json'
            original = seed.read_bytes()
            for p in output.rglob('*'):
                self.assertEqual(p.stat().st_mode & 0o077, 0)
            candidate = json.loads((output/'bootstrap.candidate-stage.json').read_bytes())['stages']['mosip']
            self.assertFalse(candidate['approved'])
            self.assertIn({'path': str(seed), 'sha256': digest(original), 'private': True}, candidate['bound_files'])
            seed.write_bytes(original+b' ')
            from reference_stages import prepare_bundle_tools
            with self.assertRaises(ValueError):
                prepare_bundle_tools({'stages': {'mosip': candidate}}, work)
            seed.write_bytes(original)
            prepare(inputs, baseline, root/'retained', fixture()[4], seed, captcha_environment={})
            self.assertEqual((root/'retained/credentials.json').read_bytes(), original)
            bad = copy.deepcopy(stage)
            bad['bound_files'] = [r for r in bound if r['path'] != str(baseline)]
            with self.assertRaisesRegex(ValueError, 'absent'):
                prepare_candidates({'mosip': bad}, commands, CredentialSnapshot().pair())
            baseline.write_bytes(before+b' ')
            with self.assertRaisesRegex(ValueError, 'changed after review'):
                prepare_candidates({'mosip': stage}, commands, CredentialSnapshot().pair())

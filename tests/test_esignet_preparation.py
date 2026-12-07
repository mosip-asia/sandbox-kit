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
import kit_environments as ke

REFERENCE = ke.reference()['id']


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
        # eSignet preparation itself does not connect; reviewed public-entry publication does.
        self.assertIn("inputs.action != 'prepare-esignet'", network['if'])
        self.assertIn("inputs.final_action == 'publish-public-entry'", network['if'])
        dispatch = steps['Initialize existing state backend and run guarded reviewed stage']
        for name in CAPTCHA_ENV:
            self.assertEqual(dispatch['env'][name], "${{ (inputs.action == 'prepare-esignet' || inputs.final_action == 'prepare-esignet' || inputs.final_action == 'fresh') && secrets."+name+" || '' }}")
        self.assertIn('"$ACTION" != prepare-esignet', dispatch['run'])
        # Only guard reconciliation reads the Actions API, to prove its owner run finished.
        self.assertEqual(dispatch['env']['GH_TOKEN'], "${{ inputs.action == 'reconcile-guard' && github.token || '' }}")
        self.assertEqual(workflow['on']['workflow_call']['inputs']['action']['type'], 'string')
        self.assertTrue(workflow['on']['workflow_call']['inputs']['action']['required'])
        self.assertIn('prepare-esignet', (KIT / 'scripts/operations/reference_stages.py').read_text())

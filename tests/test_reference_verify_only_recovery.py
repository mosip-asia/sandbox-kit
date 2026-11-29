"""A recovery without a scoped repair flag only re-verifies and applies nothing, so it is allowed only when nothing is left to apply.

Finding (offline, with the real run_stages, initialize_stage and InitializationRecord): after a platform apply that stopped part way, a plain `recover`
(no repair flag) ran the verification, passed it, and recorded the initialization `verified` although the fresh plan still had resources to create or change:
the verification checks the initialization outcome (schemas, the IAM handshake), not every resource the plan manages. The stage now refuses that recovery
unless the fresh plan shows no managed change. A no-op plan is necessary and is not proof: the verification must still pass and the record's binding
must still match the current initializer inputs.

REAL: reference_stages.run_stages, reference_first_run.initialize_stage and InitializationRecord, reference_initialization.run_initialization,
reference_runtime.Commands. SIMULATED: terraform (the plan runs `true` through the real command runner), the protected record store, the cluster adapter."""
import copy
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import json
import reference_first_run as rfr
import reference_stages
import test_reference_inspect_after_deploy as base

KEYCLOAK = 'module.reference[0].module.external[0].module.keycloak.helm_release.external'
NAMESPACE = 'module.reference[0].module.prerequisites[0].kubernetes_namespace_v1.x[%d]'


def plan(others, initializer=('no-op',)):
    changes = [{'address': KEYCLOAK, 'mode': 'managed', 'type': 'helm_release',
                'change': {'actions': list(initializer), 'before': None, 'after': {'name': 'keycloak', 'namespace': 'keycloak', 'version': '1'}}}]
    for index, actions in enumerate(others):
        changes.append({'address': NAMESPACE % index, 'mode': 'managed', 'type': 'kubernetes_namespace_v1', 'change': {'actions': list(actions), 'before': None, 'after': {}}})
    return {'variables': {'reference': {'value': {'stage': 'complete'}}}, 'resource_changes': changes}


class Plan(base.Plan):
    decoded = None

    def verify_binary(self, phase):
        self.commands.invoke(phase + '-show', ['true'])
        return Plan.decoded


class Adapter(base.Adapter):
    ok = True
    applied = []

    def verify(self):
        if not Adapter.ok:
            raise RuntimeError('verification failed')
        return super().verify()

    def recover_platform_before_initialization(self, plan_):
        Adapter.applied.append('scoped repair')


class Recovery(base.Case):
    def setUp(self):
        super().setUp()
        Adapter.ok, Adapter.applied = True, []
        Plan.decoded = plan([['create']], ('create',))
        self.run_stage('deploy', 'first')
        stored = json.loads(self.records.stored)
        stored['status'] = 'started'                                   # the live run: the apply ran, the verification did not complete
        stored.pop('report_sha256', None)
        self.records.stored = json.dumps(stored).encode()

    def run_stage(self, action, directory, review=None):
        factory = lambda commands, name, generation: rfr.InitializationRecord(commands, name, generation, run=self.records)
        return reference_stages.run_stages(action, {'platform': review or self.review()}, self.commands(directory), lambda c, r, rv: Plan(c, r, rv),
                                           lambda commands, name, review_: Adapter(commands), factory)

    def status(self):
        return json.loads(self.records.stored)['status']

    def test_a_completed_apply_whose_verification_now_passes_is_recorded_verified(self):
        Plan.decoded = plan([['no-op']])
        self.run_stage('recover', 'recover')
        self.assertEqual(self.status(), 'verified')

    def test_a_no_op_plan_is_not_proof_verification_must_also_pass(self):
        Plan.decoded = plan([['no-op']])
        Adapter.ok = False
        with self.assertRaisesRegex(RuntimeError, 'verification failed'):
            self.run_stage('recover', 'recover')
        self.assertEqual(self.status(), 'started')                        # still unverified: the failure is not papered over

    def test_a_no_op_plan_is_not_proof_the_records_binding_must_match_the_current_initializer_inputs(self):
        Plan.decoded = plan([['no-op']])
        Plan.decoded['resource_changes'][0]['change']['after']['version'] = '2'       # a fix changed an initializer value
        with self.assertRaisesRegex(ValueError, 'Initialization recovery binding differs'):
            self.run_stage('recover', 'recover')
        self.assertEqual(self.status(), 'started')

    def test_a_platform_with_anything_left_to_create_change_or_delete_is_never_recorded_verified(self):
        for label, others in (('create', [['create']]), ('update', [['update']]), ('delete', [['delete']]), ('replace', [['delete', 'create']]),
                              ('mixed', [['no-op'], ['create']])):
            with self.subTest(label):
                Plan.decoded = plan(others)
                with self.assertRaisesRegex(ValueError, 'nothing left to apply'):
                    self.run_stage('recover', 'r-' + label)
                self.assertEqual(self.status(), 'started')

    def test_an_initializer_that_would_change_is_refused_as_well(self):
        for action in (['update'], ['create'], ['delete', 'create']):
            Plan.decoded = plan([['no-op']], action)
            with self.assertRaises(ValueError):
                self.run_stage('recover', 'init-' + '-'.join(action))
            self.assertEqual(self.status(), 'started')

    def test_the_refusal_happens_before_any_cluster_read_or_verification(self):
        Plan.decoded = plan([['create']])
        reads = []
        original = Adapter.verify
        Adapter.verify = lambda self_: reads.append('verify') or original(self_)
        try:
            with self.assertRaises(ValueError):
                self.run_stage('recover', 'early')
        finally:
            Adapter.verify = original
        self.assertEqual(reads, [])

    def test_a_scoped_repair_that_applies_keeps_its_own_rules_and_is_not_caught_by_this_one(self):
        review = dict(self.review(), platform_preinitialization_recovery=True)
        Plan.decoded = plan([['create']])
        try:
            self.run_stage('recover', 'scoped', review)
        except Exception as exc:                                           # its own rules may refuse; this guard's message must not be the reason
            self.assertNotIn('nothing left to apply', str(exc))

    def test_deploy_and_inspect_are_unchanged(self):
        Plan.decoded = plan([['no-op']])
        with self.assertRaises(ValueError):                                # deploy over an existing started record is still refused
            self.run_stage('deploy', 'deploy-again')


if __name__ == '__main__':
    unittest.main()

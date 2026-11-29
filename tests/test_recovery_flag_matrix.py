"""The verification-only recovery rule against every recovery flag, every stage and the selection profile.

The rule (reference_stages.run_stages): a `recover` with no scoped repair flag only re-verifies and applies nothing, so it is refused unless the fresh plan shows no
managed change. This matrix runs the real `run_stages` over (stage x flag x plan) with a recording adapter and shows the rule applies to exactly the unflagged
recover on the three initialized stages, and nowhere else: every flagged repair, the Rancher and hosts stages, deploy, verify, inspect and the selection profile
behave as before.

REAL: run_stages, initialize_stage, InitializationRecord, run_initialization, Commands. SIMULATED: terraform, the record store, the cluster adapter (it records which
repair method ran)."""
import copy
import json
import unittest.mock
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import reference_first_run as rfr
import reference_stages
import review_without_recovery
import test_reference_inspect_after_deploy as base

MESSAGE = 'Verification-only recovery applies nothing'
KEYCLOAK = 'module.reference[0].module.external[0].module.keycloak.helm_release.external'
OTHER = 'module.reference[0].module.prerequisites[0].kubernetes_namespace_v1.x[0]'
FLAG_STAGE = {'observation_install_recovery': 'observation', 'observation_preinitialization_recovery': 'observation', 'platform_preinitialization_recovery': 'platform',
              'mosip_preinitialization_recovery': 'mosip', 'mosip_completion_recovery': 'mosip', 'platform_completion_recovery': 'platform'}


def plan(other):
    return {'variables': {'reference': {'value': {'stage': 'observation'}}}, 'resource_changes': [
        {'address': KEYCLOAK, 'mode': 'managed', 'type': 'helm_release', 'change': {'actions': ['no-op'], 'before': None, 'after': {'name': 'keycloak', 'namespace': 'keycloak', 'version': '1'}}},
        {'address': OTHER, 'mode': 'managed', 'type': 'kubernetes_namespace_v1', 'change': {'actions': list(other), 'before': None, 'after': {}}}]}


class Plan(base.Plan):
    decoded = plan(['no-op'])

    def verify_binary(self, phase):
        self.commands.invoke(phase + '-show', ['true'])
        return Plan.decoded


class Adapter(base.Adapter):
    ran = []

    def __init__(self, commands):
        super().__init__(commands)
        self.config = {'previous_initialization_record': {}}

    def obj(self, record):
        return {'binding': Adapter.binding}

    def recover_observation_install(self, plan_): Adapter.ran.append('observation_install_recovery')
    def recover_observation_before_initialization(self, plan_): Adapter.ran.append('observation_preinitialization_recovery')
    def recover_platform_before_initialization(self, plan_): Adapter.ran.append('platform_preinitialization_recovery')
    def recover_mosip_before_initialization(self, plan_): Adapter.ran.append('mosip_preinitialization_recovery')
    def complete_mosip_after_initializer(self, plan_): Adapter.ran.append('mosip_completion_recovery')
    def complete_platform_after_initializer(self, plan_): Adapter.ran.append('platform_completion_recovery')


class Watched(tuple):
    """The flag list with a counter: the rule consults it exactly when it is reached."""
    reads = 0

    def __iter__(self):
        Watched.reads += 1
        return super().__iter__()


class Reach(base.Case):
    """Where the rule is reached, shown by watching the one list it reads, and that a normal first deployment is unchanged."""
    def setUp(self):
        super().setUp()
        Adapter.ran, Adapter.binding = [], None
        patch = unittest.mock.patch.object(review_without_recovery, 'FLAGS', Watched(tuple(sorted(FLAG_STAGE))))
        patch.start()
        self.addCleanup(patch.stop)
        Watched.reads = 0

    def run_action(self, action, stage, directory, flag=None):
        review = dict(self.review(), **({flag: True} if flag else {}))
        factory = lambda commands, name, generation: rfr.InitializationRecord(commands, name, generation, run=self.records)
        return reference_stages.run_stages(action, {stage: review}, self.commands(directory), lambda c, r, rv: Plan(c, r, rv), lambda c, n, rv: Adapter(c), factory)

    def test_a_first_deployment_of_each_initialized_stage_applies_its_plan_with_every_initializer_created_and_never_reaches_the_rule(self):
        for stage in ('observation', 'platform', 'mosip'):
            with self.subTest(stage=stage):
                self.setUp()
                Plan.decoded = plan(['create'])                                      # a first install: the initializer owner and another resource are created
                applied = []
                original = Plan.apply
                Plan.apply = lambda self_, phase: (applied.append(phase), original(self_, phase))[1]
                try:
                    result = self.run_action('deploy', stage, 'd-' + stage)
                finally:
                    Plan.apply = original
                self.assertTrue(result['initialization_executed'])
                self.assertTrue(applied)                                             # the saved plan was applied
                self.assertEqual(json.loads(self.records.stored)['status'], 'verified')
                self.assertEqual((Watched.reads, Adapter.ran), (0, []))

    def test_the_rule_is_reached_only_by_a_recover_on_an_initialized_stage(self):
        reached = {}
        for action, stage in (('deploy', 'platform'), ('verify', 'platform'), ('inspect', 'platform'), ('deploy', 'rancher'), ('deploy', 'hosts'),
                              ('recover', 'rancher'), ('recover', 'hosts'), ('recover', 'platform')):
            self.setUp()
            Plan.decoded = plan(['create'])
            if (action, stage) == ('recover', 'platform'):
                factory = lambda commands, name, generation: rfr.InitializationRecord(commands, name, generation, run=self.records)
                reference_stages.run_stages('deploy', {stage: self.review()}, self.commands('seed'), lambda c, r, rv: Plan(c, r, rv), lambda c, n, rv: Adapter(c), factory)
                stored = json.loads(self.records.stored)
                stored['status'] = 'started'
                stored.pop('report_sha256', None)
                self.records.stored = json.dumps(stored).encode()
                Adapter.binding = stored['binding']
                Watched.reads = 0
            try:
                self.run_action(action, stage, 'x-%s-%s' % (action, stage))
            except Exception as exc:
                self.assertTrue(action == 'recover' or MESSAGE not in str(exc))
            reached[(action, stage)] = Watched.reads > 0
        self.assertEqual({key for key, value in reached.items() if value}, {('recover', 'platform')}, reached)

    def test_a_flagged_recover_reaches_the_flag_list_but_is_never_refused_by_the_rule(self):
        for flag, stage in FLAG_STAGE.items():
            with self.subTest(flag=flag):
                self.setUp()
                factory = lambda commands, name, generation: rfr.InitializationRecord(commands, name, generation, run=self.records)
                Plan.decoded = plan(['create'])
                reference_stages.run_stages('deploy', {stage: self.review()}, self.commands('seed'), lambda c, r, rv: Plan(c, r, rv), lambda c, n, rv: Adapter(c), factory)
                stored = json.loads(self.records.stored)
                stored['status'] = 'started'
                stored.pop('report_sha256', None)
                self.records.stored = json.dumps(stored).encode()
                Adapter.binding = stored['binding']
                try:
                    self.run_action('recover', stage, 'f-' + flag, flag)
                except Exception as exc:
                    self.assertNotIn(MESSAGE, str(exc))
                self.assertEqual(Adapter.ran, [flag])


class Matrix(base.Case):
    def setUp(self):
        super().setUp()
        Adapter.ran, Adapter.binding = [], None

    def start_record(self, stage):
        Plan.decoded = plan(['create'])
        factory = lambda commands, name, generation: rfr.InitializationRecord(commands, name, generation, run=self.records)
        reference_stages.run_stages('deploy', {stage: self.review()}, self.commands('first-' + stage), lambda c, r, rv: Plan(c, r, rv), lambda c, n, rv: Adapter(c), factory)
        stored = json.loads(self.records.stored)
        stored['status'] = 'started'
        stored.pop('report_sha256', None)
        self.records.stored = json.dumps(stored).encode()
        Adapter.binding = stored['binding']

    def recover(self, stage, other, flag=None, directory='r'):
        review = dict(self.review(), **({flag: True} if flag else {}))
        factory = lambda commands, name, generation: rfr.InitializationRecord(commands, name, generation, run=self.records)
        Plan.decoded = plan(other)
        return reference_stages.run_stages('recover', {stage: review}, self.commands(directory), lambda c, r, rv: Plan(c, r, rv), lambda c, n, rv: Adapter(c), factory)

    def test_the_flag_list_the_rule_consults_is_every_recovery_flag_the_stages_know(self):
        self.assertEqual(set(review_without_recovery.FLAGS), set(FLAG_STAGE))

    def test_an_unflagged_recover_with_a_change_is_refused_on_each_initialized_stage_and_with_none_it_verifies(self):
        for stage in ('observation', 'platform', 'mosip'):
            for other, refused in ((['no-op'], False), (['create'], True), (['update'], True), (['delete', 'create'], True)):
                with self.subTest(stage=stage, other=other):
                    self.setUp()
                    self.start_record(stage)
                    if refused:
                        with self.assertRaisesRegex(ValueError, MESSAGE):
                            self.recover(stage, other)
                        self.assertEqual(json.loads(self.records.stored)['status'], 'started')
                    else:
                        self.recover(stage, other)
                        self.assertEqual(json.loads(self.records.stored)['status'], 'verified')
                    self.assertEqual(Adapter.ran, [])                              # no repair method runs without a flag

    def test_every_flagged_repair_is_untouched_by_the_rule_it_still_runs_its_own_method_with_a_plan_that_has_changes(self):
        for flag, stage in FLAG_STAGE.items():
            with self.subTest(flag=flag):
                self.setUp()
                self.start_record(stage)
                try:
                    self.recover(stage, ['create'], flag)
                except Exception as exc:                                           # a repair may fail on its own rules; this rule must not be the reason
                    self.assertNotIn(MESSAGE, str(exc))
                self.assertEqual(Adapter.ran, [flag])

    def test_a_flag_on_the_wrong_stage_or_action_is_refused_by_the_existing_checks_not_this_one(self):
        for flag, stage in FLAG_STAGE.items():
            other_stage = next(s for s in ('observation', 'platform', 'mosip') if s != stage)
            with self.subTest(flag=flag):
                self.setUp()
                self.start_record(other_stage)
                with self.assertRaises(ValueError) as caught:
                    self.recover(other_stage, ['create'], flag)
                self.assertNotIn(MESSAGE, str(caught.exception))
                self.assertEqual(Adapter.ran, [])

    def test_deploy_and_verify_and_inspect_and_the_rancher_and_hosts_stages_do_not_consult_the_rule(self):
        self.start_record('platform')
        Plan.decoded = plan(['create'])
        factory = lambda commands, name, generation: rfr.InitializationRecord(commands, name, generation, run=self.records)
        for action in ('verify', 'inspect'):                                       # verify runs the plan machinery with changes in the plan, as before; inspect is the read-only snapshot
            try:
                reference_stages.run_stages(action, {'platform': self.review()}, self.commands(action), lambda c, r, rv: Plan(c, r, rv), lambda c, n, rv: Adapter(c), factory)
            except Exception as exc:
                self.assertNotIn(MESSAGE, str(exc))
        source = (KIT / 'scripts/operations/reference_stages.py').read_text()
        rule = source[source.index("            if action == 'recover':\n                from review_without_recovery"):]
        rule = rule[:rule.index("        adapter = adapter_factory")]
        self.assertIn("if action == 'recover':", rule)                              # the rule sits inside the branch of the initialized stages only
        self.assertNotIn("name == 'rancher'", rule)

    def test_the_selection_profile_never_reaches_the_rule_its_recovery_is_refused_first(self):
        commands = SimpleNamespace(environment='hackathon-small')
        with self.assertRaisesRegex(ValueError, 'Selection recovery is not implemented'):
            reference_stages.run_stages('recover', {'mosip': {}}, commands)


if __name__ == '__main__':
    unittest.main()

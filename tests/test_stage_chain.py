"""One-run chain: the same guarded steps in order, with the recipe each step needs. No AWS or Terraform."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT/'scripts/operations'))
import stage_chain


class Harness(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        (self.temp/'reference-logs').mkdir()
        self.reviews, self.calls, self.kept = {}, [], []
        self.plan_stages, self.gated, self.marked = [], [], []
        self.capability = True
        self.enforce_fresh_contract = False
        self.reviews['src'] = self.publish({'stages': {'mosip': {'capability': {}}}})

    def record_plan(self, stage, value):
        self.plan_stages.append(stage)
        return 'd' * 64 if isinstance(value, str) else None

    def publish(self, review):
        raw = json.dumps(review).encode()
        digest = hashlib.sha256(raw).hexdigest()
        self.reviews[digest] = raw
        return digest

    def args(self, final='deploy', authorization='user-2026-11-11-fresh-rebuild'):
        return argparse.Namespace(environment='sandboxkit', review=self.reviews['src'], recipe='esignet-phase:1x2x'+'0'*64, final=final, authorization=authorization,
                                  chain_id='chain-4290',
                                  run_id='4290', runner_temp=str(self.temp), role='arn:aws:iam::1:role/r', account='1', region='r', bucket='b')

    def fake_run(self, argv, stdout=None, stderr=None, env=None):
        if argv[0] == 'aws' and 'sync' in argv:
            source, target = argv[argv.index('sync')+1], argv[argv.index('sync')+2]
            if source.startswith('s3://'):
                sha = source.rstrip('/').rsplit('/', 1)[1]
                Path(target, 'stage.json').write_bytes(self.reviews[sha])
            else:
                self.kept.append(target.split('/runs/')[1])
            return types.SimpleNamespace(returncode=0)
        command = argv[argv.index('--')+1:]
        script = Path(command[1]).name
        action = command[command.index('--action')+1]
        work = Path(command[command.index('--work')+1]); work.mkdir(parents=True, exist_ok=True)
        if script == 'review_preparation.py':
            recipe = command[command.index('--recipe')+1]
            self.calls.append((action, recipe))
            source = json.loads(Path(command[command.index('--bundle')+1], 'stage.json').read_text())
            stage = dict(source['stages']['mosip']) if self.capability else {}
            if self.enforce_fresh_contract and recipe.startswith('esignet-phase:'):
                self.assertIn('esignet_preparation', stage)
                self.assertIn('mosip_handoff', stage)
            if recipe.startswith('esignet-compile:'):
                stage['mosip_handoff'] = {'review_sha256': recipe.split(':', 1)[1].split('x', 1)[0]}
            if self.capability:
                stage['capability'] = {}
            sha = self.publish({'stages': {'mosip': stage}, 'n': len(self.calls)})
            (work/'review-result.json').write_text(json.dumps({'review_sha256': sha, 'approved': action == 'approve-review'}))
        else:
            self.calls.append((action, command[command.index('--review-sha256')+1]))
            (work/'out.json').write_text('{}')
        return types.SimpleNamespace(returncode=0)

    def chain(self, **kwargs):
        chain = stage_chain.Chain(self.args(**kwargs), run=self.fake_run,
                                  plan_recorder=self.record_plan,
                                  mutation_gate=lambda *args: self.gated.append(args),
                                  marker=lambda *args: self.marked.append(args))
        import reference_stages
        original = reference_stages.prepare_bundle_tools
        reference_stages.prepare_bundle_tools = lambda review, bundle: None
        self.addCleanup(setattr, reference_stages, 'prepare_bundle_tools', original)
        return chain, chain.execute()


class Chain(Harness):
    def test_capability_chain_runs_each_guarded_step_with_the_next_recipe(self):
        _, results = self.chain()
        actions = [c[0] for c in self.calls]
        self.assertEqual(actions, ['prepare-review', 'plan', 'prepare-review', 'approve-review', 'deploy'])
        self.assertEqual(self.calls[2][1], 'plan-execution:429002')
        self.assertEqual(self.calls[3][1], 'user-2026-11-11-fresh-rebuild')
        self.assertEqual(self.calls[4][1], results[3]['review_sha256'])
        self.assertEqual(self.kept, ['429002/commands/', '429005/commands/'])

    def test_plain_stage_uses_its_stage_execution_recipe(self):
        self.capability = False
        self.reviews['src'] = self.publish({'stages': {'mosip': {}}})
        self.chain(final='recover')
        self.assertEqual(self.calls[2][1], 'stage-execution:429002')

    def test_compile_chain_skips_plan_and_approval(self):
        self.chain(final='prepare-esignet', authorization='')
        self.assertEqual([c[0] for c in self.calls], ['prepare-review', 'prepare-esignet'])

    def test_unknown_action_or_missing_authorization_runs_nothing(self):
        for kwargs in ({'final': 'cleanup'}, {'authorization': 'someone'}):
            with self.subTest(kwargs), self.assertRaises(ValueError):
                self.chain(**kwargs)
        self.assertEqual(self.calls, [])

    def test_a_failed_step_stops_the_chain(self):
        original = self.fake_run
        def failing(argv, **kwargs):
            if 'plan' in argv: return types.SimpleNamespace(returncode=1)
            return original(argv, **kwargs)
        chain = stage_chain.Chain(self.args(), run=failing)
        import reference_stages
        reference_stages.prepare_bundle_tools, saved = (lambda review, bundle: None), reference_stages.prepare_bundle_tools
        try:
            with self.assertRaises(RuntimeError): chain.execute()
        finally:
            reference_stages.prepare_bundle_tools = saved
        self.assertEqual([c[0] for c in self.calls], ['prepare-review'])


if __name__ == '__main__':
    unittest.main()


class FreshGroups(Harness):
    def setUp(self):
        super().setUp()
        template = self.publish({'stages': {'mosip': {'esignet_preparation': {}}}, 'template': True})
        original = stage_chain.COMPILER_TEMPLATE
        stage_chain.COMPILER_TEMPLATE = template
        self.addCleanup(setattr, stage_chain, 'COMPILER_TEMPLATE', original)
        self.reviews['src'] = self.publish({'stages': {'mosip': {
            'esignet_preparation': {}, 'mosip_handoff': {'review_sha256': 'a'*64}}}})
        self.enforce_fresh_contract = True

    def args(self, final='fresh', authorization='user-2026-11-11-fresh-rebuild', recipe='esignet-fresh:corex4294x428x'+'a'*64):
        a = super().args(final, authorization)
        a.recipe = recipe
        match = stage_chain.FRESH.fullmatch(recipe)
        if match and match.group(1) in ('all', 'core'):
            a.review = match.group(5)
        return a

    def chain(self, **kwargs):
        chain = stage_chain.Chain(self.args(**kwargs), run=self.fake_run,
                                  plan_recorder=self.record_plan,
                                  mutation_gate=lambda *args: self.gated.append(args),
                                  marker=lambda *args: self.marked.append(args))
        import reference_stages
        original = reference_stages.prepare_bundle_tools
        reference_stages.prepare_bundle_tools = lambda review, bundle: None
        self.addCleanup(setattr, reference_stages, 'prepare_bundle_tools', original)
        return chain, chain.execute()

    def recipes(self):
        return [c[1] for c in self.calls if c[0] in ('prepare-review',)]

    def test_core_group_runs_each_phase_then_recompiles_with_the_dependencies_handoff(self):
        chain, _ = self.chain()
        recipes = self.recipes()
        phases = [r for r in recipes if r.startswith('esignet-phase:')]
        self.assertEqual([r.split('x')[2][:8] for r in phases],
                         [stage_chain.PHASE_TEMPLATES[p][:8] for p in ('integration', 'database', 'iam', 'iam', 'dependencies')])
        compiles = [r for r in recipes if r.startswith('esignet-compile:')]
        self.assertEqual(compiles[0], 'esignet-compile:'+'a'*64)
        inspect_run = next(row['outputs_run_id'] for row in chain.results if row.get('action') == 'inspect')
        self.assertTrue(phases[3].endswith('x'+inspect_run))  # IAM deploy binds the inspect run's change plan
        self.assertTrue(phases[4].endswith('xdependencies'))
        actions = [c[0] for c in self.calls if c[0] not in ('prepare-review', 'approve-review', 'plan')]
        self.assertEqual(actions, ['prepare-esignet', 'deploy', 'deploy', 'inspect', 'deploy', 'verify', 'prepare-esignet'])
        compile_recipe = recipes[-1]
        dependencies_run = next(row['outputs_run_id'] for row in chain.results
                                if row.get('action') == 'verify' and row.get('review_sha256'))
        first_compile_run = next(row['outputs_run_id'] for row in chain.results
                                 if row.get('action') == 'prepare-esignet')
        self.assertEqual(compile_recipe, 'esignet-compile:'+'a'*64+'x'+dependencies_run+'x'+first_compile_run)
        self.assertEqual(chain.handoff['compile_run'], chain.results[-1]['outputs_run_id'])
        self.assertEqual(self.plan_stages, ['esignet-integration', 'esignet-database', 'esignet-iam'])
        self.assertEqual([row[0] for row in self.gated], self.plan_stages)
        self.assertEqual(self.marked, [(stage, 1, status) for stage in self.plan_stages
                                       for status in ('applying', 'applied', 'verified')])

    def test_final_group_verifies_then_runs_the_journey_on_the_approved_verify_review(self):
        chain, _ = self.chain(recipe='esignet-fresh:finalx4294x428')
        actions = [c[0] for c in self.calls]
        self.assertEqual(actions[-3:], ['prepare-review', 'approve-review', 'journey'])
        self.assertEqual(self.calls[-3][1], 'journey')
        self.assertEqual(self.plan_stages, ['esignet-journey'])
        self.assertEqual([row[0:2] for row in self.gated], [('esignet-journey', 'journey')])
        self.assertEqual(self.marked, [('esignet-journey', 1, status)
                                       for status in ('applying', 'applied', 'verified')])

    def test_all_groups_carry_the_compiler_and_dependency_handoffs_through_journey(self):
        chain, _ = self.chain(recipe='esignet-fresh:allx4294x428x'+'a'*64)
        self.assertEqual(chain.handoff['group'], 'all')
        self.assertEqual(self.plan_stages, ['esignet-integration', 'esignet-database', 'esignet-iam',
                                            'esignet-bootstrap', 'esignet-partner', 'esignet-services',
                                            'esignet-journey'])
        self.assertEqual([row[0] for row in self.gated], self.plan_stages)
        actions = [row[0] for row in self.calls]
        self.assertEqual(actions[-3:], ['prepare-review', 'approve-review', 'journey'])

    def test_hackathon_all_groups_include_the_artifact_copy_and_storage_phases(self):
        a = self.args(recipe='esignet-fresh:allx4294x428x'+'a'*64)
        a.environment = 'hackathon-small'
        template = stage_chain.COMPILER_TEMPLATE
        phases = dict.fromkeys(stage_chain.PHASE_TEMPLATES, 'b'*64)
        phases.update(storage='c'*64, copies='d'*64)
        chain = stage_chain.Chain(a, run=self.fake_run, plan_recorder=self.record_plan,
                                  mutation_gate=lambda *args: self.gated.append(args),
                                  marker=lambda *args: self.marked.append(args))
        import reference_stages
        original = reference_stages.prepare_bundle_tools
        reference_stages.prepare_bundle_tools = lambda review, bundle: None
        self.addCleanup(setattr, reference_stages, 'prepare_bundle_tools', original)
        with patch.object(stage_chain, 'templates', return_value=(template, phases)):
            chain.execute()
        self.assertLess(self.plan_stages.index('esignet-integration'), self.plan_stages.index('esignet-copies'))
        self.assertLess(self.plan_stages.index('esignet-copies'), self.plan_stages.index('esignet-storage'))
        self.assertLess(self.plan_stages.index('esignet-storage'), self.plan_stages.index('esignet-database'))
        self.assertIn('esignet-journey', self.plan_stages)

    def test_recompiling_groups_require_the_mosip_review(self):
        with self.assertRaises(ValueError):
            self.chain(recipe='esignet-fresh:servicesx4294x428')
        self.assertEqual(self.calls, [])

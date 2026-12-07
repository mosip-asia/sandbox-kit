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
sys.path.insert(0, str(KIT/'scripts/implementation'))
import stage_chain
import kit_environments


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
        return argparse.Namespace(environment=kit_environments.reference()['id'], review=self.reviews['src'], recipe='esignet-phase:1x2x'+'0'*64, final=final, authorization=authorization,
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
    def test_public_entry_smoke_runs_reviewed_create_and_cleanup_in_one_chain(self):
        import os
        args = self.args(final='smoke-public-entry')
        args.recipe = 'public-entry-smoke'
        chain = stage_chain.Chain(args, run=self.fake_run)
        sequence = []
        def review(step, action, sha, recipe):
            sequence.append((step, action, recipe))
            result = {'review_sha256': ('%064x' % step), 'plan_sha256': 'f' * 64 if action == 'approve-review' else None}
            chain.results.append(result)
            return result['review_sha256']
        def stage(step, action, sha, **kwargs):
            sequence.append((step, action, kwargs.get('chain_stage'), kwargs.get('chain_attempt')))
            chain.results.append({'outputs_run_id': str(step).zfill(6)})
        with patch.dict(os.environ, {'KIT_PUBLIC_ENTRY_SMOKE_SOURCE_CIDR': '8.8.4.4/32'}), \
                patch.object(chain, 'review_step', side_effect=review), \
                patch.object(chain, 'stage_step', side_effect=stage), \
                patch.object(chain, 'gate_smoke', side_effect=lambda *values: sequence.append(('gate', values[0], values[-1]))), \
                patch.object(chain, 'mark_smoke', side_effect=lambda *values: sequence.append(('mark', *values))):
            chain.execute()
        self.assertIn((2, 'plan', 'public-entry', 1), sequence)
        self.assertIn((7, 'plan', 'public-entry', 2), sequence)
        self.assertIn(('gate', 'deploy', 1), sequence)
        self.assertIn(('gate', 'cleanup', 2), sequence)
        self.assertEqual(sequence[-2:], [('mark', 'applied', 2), ('mark', 'verified', 2)])

    def test_failed_create_still_runs_the_separate_reviewed_cleanup_attempt(self):
        import os
        args = self.args(final='smoke-public-entry')
        args.recipe = 'public-entry-smoke'
        chain = stage_chain.Chain(args, run=self.fake_run)
        sequence = []
        def review(step, action, sha, recipe):
            sequence.append((step, action, recipe))
            result = {'review_sha256': ('%064x' % step), 'plan_sha256': 'f' * 64 if action == 'approve-review' else None}
            chain.results.append(result)
            return result['review_sha256']
        def stage(step, action, sha, **kwargs):
            sequence.append((step, action, kwargs.get('chain_stage'), kwargs.get('chain_attempt')))
            if action == 'deploy':
                raise RuntimeError('post-apply verification failed')
            chain.results.append({'outputs_run_id': str(step).zfill(6)})
        with patch.dict(os.environ, {'KIT_PUBLIC_ENTRY_SMOKE_SOURCE_CIDR': '8.8.4.4/32'}), \
                patch.object(chain, 'review_step', side_effect=review), \
                patch.object(chain, 'stage_step', side_effect=stage), \
                patch.object(chain, 'gate_smoke', side_effect=lambda *values: sequence.append(('gate', values[0], values[-1]))), \
                patch.object(chain, 'mark_smoke', side_effect=lambda *values: sequence.append(('mark', *values))):
            with self.assertRaisesRegex(RuntimeError, 'cleanup attempt completed'):
                chain.execute()
        self.assertIn(('mark', 'failed', 1), sequence)
        self.assertIn((7, 'plan', 'public-entry', 2), sequence)
        self.assertIn(('gate', 'cleanup', 2), sequence)
        self.assertEqual(sequence[-2:], [('mark', 'applied', 2), ('mark', 'verified', 2)])

    def publication(self, final, recipe, fail=None):
        """Run a production public-entry final action with every step stubbed; `fail` names (step action, attempt) pairs that raise."""
        args = self.args(final=final)
        args.recipe = recipe
        chain = stage_chain.Chain(args, run=self.fake_run)
        sequence = []
        attempt = {'now': 1}
        def review(step, action, sha, recipe):
            sequence.append((step, action, recipe))
            result = {'review_sha256': ('%064x' % step), 'plan_sha256': 'f' * 64 if action == 'approve-review' else None}
            chain.results.append(result)
            return result['review_sha256']
        def stage(step, action, sha, **kwargs):
            sequence.append((step, action, kwargs.get('chain_attempt')))
            if fail and (action, attempt['now']) in fail:
                raise RuntimeError('stage failed')
            chain.results.append({'outputs_run_id': str(step).zfill(6)})
        def gate(action, sha, plan_sha, issued_at, number):
            attempt['now'] = number
            sequence.append(('gate', action, number))
        def next_attempt():  # what the chain state would hold: one more than the attempts whose plan was recorded
            return max([item[2] for item in sequence if len(item) == 3 and item[1] == 'plan'] or [0]) + 1
        patches = (patch.object(chain, 'next_public_entry_attempt', side_effect=next_attempt),
                   patch.object(chain, 'review_step', side_effect=review), patch.object(chain, 'stage_step', side_effect=stage),
                   patch.object(chain, 'gate_smoke', side_effect=gate),
                   patch.object(chain, 'mark_smoke', side_effect=lambda *values: sequence.append(('mark', *values))))
        return chain, sequence, patches

    def run_publication(self, final='publish-public-entry', recipe='public-entry-publish', fail=None):
        import public_entry_probe
        chain, sequence, patches = self.publication(final, recipe, fail)
        error = None
        with patches[0], patches[1], patches[2], patches[3], patches[4], \
                patch.object(chain, 'record_published_intent', side_effect=lambda intent='published': sequence.append(('intent', intent))), \
                patch.object(public_entry_probe, 'verify', return_value={'public_routes_passed': 4, 'public_addresses_checked': 1}):
            try:
                chain.execute()
            except Exception as caught:
                error = caught
        return sequence, error

    def test_publish_runs_prepare_then_a_preflighted_publish_as_two_reviewed_attempts(self):
        sequence, error = self.run_publication()
        self.assertIsNone(error)
        recipes = [item[2] for item in sequence if len(item) == 3 and item[1] == 'prepare-review']
        self.assertEqual(recipes, ['public-entry-prepare:4290', 'stage-execution:000002', 'public-entry-publish:4290', 'stage-execution:000007'])
        self.assertEqual([item for item in sequence if item[0] == 'gate'], [('gate', 'deploy', 1), ('gate', 'deploy', 2)])
        self.assertIn((10, 'verify', None), sequence)  # the read-only live preflight runs before the publish gate
        self.assertLess(sequence.index((10, 'verify', None)), sequence.index(('gate', 'deploy', 2)))
        self.assertEqual(sequence[-3:], [('mark', 'applied', 2), ('mark', 'verified', 2), ('intent', 'published')])  # the intent follows a verified publication
        self.assertNotIn(('gate', 'cleanup', 3), sequence)

    def test_a_failed_intent_record_leaves_the_verified_entry_published(self):
        import public_entry_probe
        chain, sequence, patches = self.publication('publish-public-entry', 'public-entry-publish', None)
        with patches[0], patches[1], patches[2], patches[3], patches[4], \
                patch.object(chain, 'record_published_intent', side_effect=RuntimeError('store unreachable')), \
                patch.object(public_entry_probe, 'verify', return_value={'public_routes_passed': 4, 'public_addresses_checked': 1}):
            chain.execute()   # must not raise
        self.assertEqual(sequence[-1], ('mark', 'verified', 2))
        self.assertFalse([item for item in sequence if len(item) == 3 and item[1] in ('unpublish', 'destroy')])

    def test_a_failed_publish_always_attempts_the_reviewed_removal_of_the_whole_entry(self):
        for failing in ({('deploy', 1)}, {('deploy', 2)}):  # a failed prepare apply and a failed publish apply both leave something to remove
            with self.subTest(failing=failing):
                sequence, error = self.run_publication(fail=failing)
                self.assertRegex(str(error), 'reviewed entry removal completed')
                self.assertEqual(sequence[-1], ('intent', 'withdrawn'))   # the removed entry is recorded as withdrawn, so resume does not bring it back
                self.assertIn((40, 'prepare-review', 'public-entry-destroy:4290'), sequence)  # from the ordinary review, in a new attempt
                number = 2 if failing == {('deploy', 1)} else 4  # after unpublish if publication began
                self.assertIn(('gate', 'cleanup', number), sequence)
                self.assertEqual(sequence[-3:-1], [('mark', 'applied', number), ('mark', 'verified', number)])
                recipes = [item[2] for item in sequence if len(item) == 3 and item[1] == 'prepare-review']
                self.assertEqual('public-entry-unpublish' in recipes, failing == {('deploy', 2)})

    def test_a_failure_before_any_apply_has_nothing_to_unpublish(self):
        sequence, error = self.run_publication(fail={('plan', 1)})
        self.assertRegex(str(error), 'stage failed|did not complete')
        self.assertNotIn(('gate', 'cleanup', 3), sequence)
        self.assertNotIn(('mark', 'applying', 1), sequence)

    def test_failed_publish_preflight_ends_its_plan_before_removal(self):
        sequence, error = self.run_publication(fail={('verify', 1)})
        self.assertRegex(str(error), 'reviewed entry removal completed')
        self.assertIn(('mark', 'failed', 2), sequence)
        self.assertLess(sequence.index(('mark', 'failed', 2)), sequence.index(('gate', 'cleanup', 3)))

    def test_a_failed_removal_after_a_failed_publish_names_the_recovery_action(self):
        sequence, error = self.run_publication(fail={('deploy', 2), ('cleanup', 4)})
        self.assertRegex(str(error), 'run destroy-public-entry')
        self.assertIn(('mark', 'failed', 4), sequence)

    def test_failed_unpublish_still_attempts_entry_removal(self):
        sequence, error = self.run_publication(fail={('deploy', 2), ('cleanup', 3)})
        self.assertRegex(str(error), 'reviewed entry removal completed')
        self.assertIn(('mark', 'failed', 3), sequence)
        self.assertIn(('gate', 'cleanup', 4), sequence)

    def test_failed_post_publication_probe_attempts_unpublish_and_removal(self):
        import public_entry_probe
        chain, sequence, patches = self.publication('publish-public-entry', 'public-entry-publish')
        with patches[0], patches[1], patches[2], patches[3], patches[4], \
                patch.object(public_entry_probe, 'verify', side_effect=ValueError('probe failed')), \
                patch.object(public_entry_probe.time, 'sleep'):
            with self.assertRaisesRegex(RuntimeError, 'reviewed entry removal completed'):
                chain.execute()
        self.assertIn(('gate', 'cleanup', 3), sequence)
        self.assertIn(('gate', 'cleanup', 4), sequence)
        self.assertNotIn(('mark', 'verified', 2), sequence)

    def test_destroy_is_a_single_reviewed_cleanup_attempt_from_the_ordinary_review_and_needs_its_recipe(self):
        sequence, error = self.run_publication(final='destroy-public-entry', recipe='public-entry-destroy')
        self.assertIsNone(error)
        self.assertEqual([item[2] for item in sequence if len(item) == 3 and item[1] == 'prepare-review'][0], 'public-entry-destroy:4290')
        self.assertEqual([item for item in sequence if item[0] == 'gate'], [('gate', 'cleanup', 1)])
        sequence, error = self.run_publication(final='destroy-public-entry', recipe='public-entry-unpublish')
        self.assertRegex(str(error), 'Entry removal requires')

    def test_unpublish_is_a_single_reviewed_cleanup_attempt_and_needs_its_recipe(self):
        sequence, error = self.run_publication(final='unpublish-public-entry', recipe='public-entry-unpublish')
        self.assertIsNone(error)
        self.assertEqual([item for item in sequence if item[0] == 'gate'], [('gate', 'cleanup', 1)])
        sequence, error = self.run_publication(final='unpublish-public-entry', recipe='public-entry-smoke-cleanup')
        self.assertRegex(str(error), 'Unpublish requires')

    def test_removal_closes_published_entry_before_destroying_it(self):
        import public_entry_status
        chain, sequence, patches = self.publication('remove-public-entry', 'public-entry-remove')
        with patches[0], patches[1], patches[2], patches[3], patches[4], \
                patch.object(public_entry_status, 'read', return_value=(None, [], None, False)), \
                patch.object(public_entry_status, 'classify', return_value=('published', '')):
            chain.execute()
        recipes = [item[2] for item in sequence if len(item) == 3 and item[1] == 'prepare-review']
        self.assertEqual(recipes[0], 'public-entry-close:4290')
        self.assertIn('public-entry-destroy:4290', recipes)
        self.assertLess(recipes.index('public-entry-close:4290'), recipes.index('public-entry-destroy:4290'))

    def test_removal_does_not_destroy_if_unpublish_fails(self):
        import public_entry_status
        chain, sequence, patches = self.publication('remove-public-entry', 'public-entry-remove', {('cleanup', 1)})
        with patches[0], patches[1], patches[2], patches[3], patches[4], \
                patch.object(public_entry_status, 'read', return_value=(None, [], None, False)), \
                patch.object(public_entry_status, 'classify', return_value=('published', '')):
            with self.assertRaisesRegex(RuntimeError, 'did not complete'):
                chain.execute()
        self.assertNotIn('public-entry-destroy:4290', [item[2] for item in sequence if len(item) == 3 and item[1] == 'prepare-review'])

    def test_create_status_failure_still_runs_reviewed_cleanup(self):
        import os
        args = self.args(final='smoke-public-entry')
        args.recipe = 'public-entry-smoke'
        chain = stage_chain.Chain(args, run=self.fake_run)
        sequence = []
        def review(step, action, sha, recipe):
            sequence.append((step, action, recipe))
            result = {'review_sha256': ('%064x' % step), 'plan_sha256': 'f' * 64 if action == 'approve-review' else None}
            chain.results.append(result)
            return result['review_sha256']
        def stage(step, action, sha, **kwargs):
            sequence.append((step, action, kwargs.get('chain_stage'), kwargs.get('chain_attempt')))
            chain.results.append({'outputs_run_id': str(step).zfill(6)})
        def marker(status, attempt):
            sequence.append(('mark', status, attempt))
            if status == 'applied' and attempt == 1:
                raise RuntimeError('marker unavailable')
        with patch.dict(os.environ, {'KIT_PUBLIC_ENTRY_SMOKE_SOURCE_CIDR': '8.8.4.4/32'}), \
                patch.object(chain, 'review_step', side_effect=review), \
                patch.object(chain, 'stage_step', side_effect=stage), \
                patch.object(chain, 'gate_smoke', side_effect=lambda *values: sequence.append(('gate', values[0], values[-1]))), \
                patch.object(chain, 'mark_smoke', side_effect=marker):
            with self.assertRaisesRegex(RuntimeError, 'cleanup attempt completed'):
                chain.execute()
        self.assertIn((7, 'plan', 'public-entry', 2), sequence)
        self.assertIn(('gate', 'cleanup', 2), sequence)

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

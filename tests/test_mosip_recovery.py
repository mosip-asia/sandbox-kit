"""Bounded MOSIP recovery: plan gate, stop rule, no claim replay, authorization bound and the workflow graph."""
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import mosip_recovery as recovery
import orchestrator_mosip_final as final
import test_chain_gate as gate_tests
import test_chain_plan_evidence as evidence_tests
import chain_plan_evidence

WORKFLOW = (KIT / '.github/workflows/sandbox-kit-orchestrator.yml').read_text()
LOG = (b'RuntimeError: Reviewed command failed: Error: release ida-otp failed, and has been uninstalled due to atomic being set: '
       b'context deadline exceeded | on main.tf line 38\n')
POD = (b'sqlalchemy.exc.OperationalError: (psycopg2.OperationalError) connection to server at "postgres.x.test" (10.0.3.153), '
       b'port 5433 failed: No route to host\n')


def plan(*rows):
    return {'resource_changes': [{'mode': 'managed', 'type': t, 'address': 'a.' + str(i), 'change': {'actions': a}}
                                 for i, (t, a) in enumerate(rows)]}


class SignatureTests(unittest.TestCase):
    def test_the_same_fault_hashes_the_same_across_attempts_and_generated_names(self):
        one = recovery.failure_signature({'stage.log': LOG, 'workloads/ns/pod-loader-zfdpr-log.txt': POD})
        two = recovery.failure_signature({'stage.log': LOG.replace(b'38', b'41'),
                                          'workloads/ns/pod-loader-abcde-log.txt': POD.replace(b'153', b'77')})
        self.assertEqual(one['signature'], two['signature'])

    def test_informational_probe_lines_are_not_failure_evidence(self):
        """Found live (chain-45256486141): `net_route=sh: 21: ip: not found` from a passing readiness probe was in every retained signature."""
        noise = b'PostgreSQL readiness passed\nnet_route=sh: 21: ip: not found\nnet_arp=\nprobe_uid=1000\ntools=python3,bash,\ndns=literal\ntcp_tool=python3\n'
        quiet = recovery.failure_signature({'preflight.log': b'PostgreSQL readiness passed\n', 'stage.log': b'ValueError: x\n'})
        noisy = recovery.failure_signature({'preflight.log': noise, 'stage.log': b'ValueError: x\n'})
        self.assertEqual(quiet, noisy)
        self.assertNotIn('net_route', ' '.join(noisy['lines']))
        # a real readiness failure is still evidence
        failed = recovery.failure_signature({'preflight.log': b'PostgreSQL readiness failed: tcp=fail errno=111 refused\n'})
        self.assertTrue(failed['lines'])

    def test_a_different_fault_changes_the_signature(self):
        other = recovery.failure_signature({'stage.log': LOG, 'workloads/ns/pod-x-log.txt': POD.replace(b'No route to host', b'Connection refused')})
        self.assertNotEqual(other['signature'], recovery.failure_signature({'stage.log': LOG, 'workloads/ns/pod-x-log.txt': POD})['signature'])

    def test_unrelated_files_do_not_count(self):
        self.assertEqual(recovery.failure_signature({'stage.log': LOG})['signature'],
                         recovery.failure_signature({'stage.log': LOG, 'init.log': b'error: noise\n'})['signature'])


class PlanGateTests(unittest.TestCase):
    def test_creates_and_no_ops_pass(self):
        self.assertTrue(recovery.assert_recovery_counts(plan(('helm_release', ['create']), ('kubernetes_secret', ['no-op']))))

    def test_update_replace_delete_and_aws_creation_are_refused(self):
        for row in (('helm_release', ['update']), ('helm_release', ['delete', 'create']), ('helm_release', ['delete']),
                    ('aws_instance', ['create'])):
            with self.subTest(row=row), self.assertRaises(recovery.RecoveryRefused):
                recovery.assert_recovery_counts(plan(('helm_release', ['create']), row))

    def test_plan_evidence_refuses_a_recovery_plan_that_changes_anything_and_uploads_nothing(self):
        for attempt, mutate_actions, ok in ((1, ['update'], True), (2, ['update'], False), (2, ['create'], True)):
            with self.subTest(attempt=attempt, actions=mutate_actions), tempfile.TemporaryDirectory() as directory:
                evidence_tests.Chain.stages, evidence_tests.Chain.transitions = {'mosip': [['planned', 'failed']] * (attempt - 1)}, []
                evidence_tests.make(directory)
                body = json.loads(Path(directory, 'prepared-plan.json').read_bytes())
                body['resource_changes'][0]['change']['actions'] = mutate_actions
                raw = json.dumps(body).encode()
                Path(directory, 'prepared-plan.json').write_bytes(raw)
                proposed = json.loads(Path(directory, 'proposed-stage.json').read_bytes())
                proposed['stages']['mosip'] = proposed['stages'].pop('capacity')
                proposed['stages']['mosip']['plan_json_sha256'] = evidence_tests.sha(raw)
                Path(directory, 'proposed-stage.json').write_text(json.dumps(proposed))
                store = evidence_tests.Store()
                if ok:
                    chain_plan_evidence.retain('e', 'chain-1', 'mosip', attempt, directory, store=store, state_factory=evidence_tests.Chain)
                else:
                    with self.assertRaises(chain_plan_evidence.EvidenceFailure) as caught:
                        chain_plan_evidence.retain('e', 'chain-1', 'mosip', attempt, directory, store=store, state_factory=evidence_tests.Chain)
                    self.assertEqual(str(caught.exception), 'recovery_plan_gate')
                    self.assertEqual((store.client.puts, evidence_tests.Chain.transitions), ({}, []))


class StopRuleTests(unittest.TestCase):
    def test_first_recovery_pass_needs_only_the_recorded_initial_failure(self):
        self.assertTrue(recovery.stop_decision(2, {1: 'a'})['allowed'])
        self.assertEqual(recovery.stop_decision(2, {})['reason'], 'previous_failure_not_recorded')

    def test_a_previous_attempt_that_left_no_diagnostics_allows_exactly_one_pass(self):
        """Found live (chain-45256486141): the MOSIP apply was cancelled by its job limit before its diagnostics step, so attempt 2 has no signature."""
        allowed = recovery.stop_decision(3, {1: 'a'}, frozenset({2}))
        self.assertEqual(allowed, {'allowed': True, 'reason': 'previous_attempt_left_no_diagnostics_one_pass_allowed'})
        self.assertEqual(recovery.stop_decision(3, {}, frozenset({1, 2})), {'allowed': False, 'reason': 'repeated_attempts_left_no_diagnostics'})
        self.assertEqual(recovery.stop_decision(4, {1: 'a'}, frozenset({2, 3})), {'allowed': False, 'reason': 'repeated_attempts_left_no_diagnostics'})
        self.assertEqual(recovery.stop_decision(3, {1: 'a'}, frozenset()), {'allowed': False, 'reason': 'previous_failure_not_recorded'})      # diagnostics exist, no signature
        self.assertEqual(recovery.stop_decision(6, {}, frozenset({5}))['reason'], 'recovery_limit')                                             # the hard limit still applies
        self.assertEqual(recovery.stop_decision(3, {1: 'a', 2: 'a'}, frozenset()), {'allowed': False, 'reason': 'repeated_failure_signature'})

    def test_attempts_that_never_reached_the_apply_are_not_apply_failures_and_are_looked_past(self):
        """Live: attempt 3 was a review that was never planned (recorded planned, expired); the comparison must look past it to attempt 2, the last apply."""
        self.assertEqual(recovery.stop_decision(4, {1: 'a'}, frozenset({2}), frozenset({3}))['reason'], 'previous_attempt_left_no_diagnostics_one_pass_allowed')
        self.assertEqual(recovery.stop_decision(4, {1: 'a', 2: 'b'}, frozenset(), frozenset({3})), {'allowed': True, 'reason': 'within_limit'})
        self.assertEqual(recovery.stop_decision(4, {1: 'a', 2: 'a'}, frozenset(), frozenset({3})), {'allowed': False, 'reason': 'repeated_failure_signature'})
        self.assertEqual(recovery.stop_decision(4, {}, frozenset({1, 2}), frozenset({3}))['reason'], 'repeated_attempts_left_no_diagnostics')
        self.assertEqual(recovery.stop_decision(3, {}, frozenset(), frozenset({1, 2}))['reason'], 'previous_failure_not_recorded')     # nothing ever applied: no recovery
        self.assertEqual(recovery.stop_decision(4, {1: 'a'}, frozenset({2}), frozenset())['reason'], 'previous_failure_not_recorded')      # attempt 3 is an apply failure with diagnostics but no signature

    # The retained stage log of attempt 10 (chain-45256486141), a stored handoff refused while the stage adapter was built; attempt 9's is identical.
    BEFORE_APPLY = 'Guard acquired: environment/sandboxkit\nSENSITIVE DEBUG LOGGING IS ENABLED (allow_sensitive_debug_logs): masking is OFF.\nTraceback (most recent call last):\n  File "/home/runner/work/mosip-sandbox-kit/mosip-sandbox-kit/scripts/operations/reference_stages.py", line 466, in <module>\n    raise SystemExit(main())\n                     ^^^^^^\n  File "/home/runner/work/mosip-sandbox-kit/mosip-sandbox-kit/scripts/operations/reference_stages.py", line 462, in main\n    print(json.dumps(run_stages(args.action, review[\'stages\'], commands, plan_document=plan_document)))\n                     ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n  File "/home/runner/work/mosip-sandbox-kit/mosip-sandbox-kit/scripts/operations/reference_stages.py", line 230, in run_stages\n    adapter = adapter_factory(commands, name, review) if bootstrap and action != \'cleanup\' and not selection else None\n              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n  File "/home/runner/work/mosip-sandbox-kit/mosip-sandbox-kit/scripts/operations/reference_first_run.py", line 215, in __init__\n    raise ValueError(\'Main platform and MOSIP require the actual preceding Rancher handoff\')\nValueError: Main platform and MOSIP require the actual preceding Rancher handoff\nGuard released: environment/sandboxkit\n'

    def test_the_real_attempt_logs_are_classified_by_what_they_prove(self):
        """Attempts 9 and 10 stopped in `adapter_factory`, before the second loop of `run_stages` that initializes and applies; attempt 8 stopped inside `initialize_stage`."""
        self.assertTrue(recovery.stage_failed_before_apply(self.BEFORE_APPLY))
        frame = '  File "/home/runner/work/mosip-sandbox-kit/mosip-sandbox-kit/scripts/operations/reference_stages.py", line 230, in run_stages\n'
        adapter_line = "    adapter = adapter_factory(commands, name, review) if bootstrap and action != 'cleanup' and not selection else None\n"
        self.assertIn(frame + adapter_line, self.BEFORE_APPLY)
        attempt_8 = self.BEFORE_APPLY.replace(frame, '  File "/home/runner/work/mosip-sandbox-kit/mosip-sandbox-kit/scripts/operations/reference_stages.py", line 246, in run_stages\n').replace(
            adapter_line, '    result = initialize_stage(action, plan, record_factory(commands, name, adapter.generation),\n'
            '  File "/home/runner/work/mosip-sandbox-kit/mosip-sandbox-kit/scripts/operations/reference_first_run.py", line 89, in initialize_stage\n    recovery_apply()\n')
        self.assertNotEqual(attempt_8, self.BEFORE_APPLY)
        self.assertFalse(recovery.stage_failed_before_apply(attempt_8))

    def test_ambiguous_or_differently_formatted_logs_are_never_classified_as_before_the_apply(self):
        good = self.BEFORE_APPLY
        frame = '  File "/home/runner/work/mosip-sandbox-kit/mosip-sandbox-kit/scripts/operations/reference_stages.py", line 230, in run_stages\n'
        adapter_line = "    adapter = adapter_factory(commands, name, review) if bootstrap and action != 'cleanup' and not selection else None\n"
        cases = {
            'not text': None, 'empty': '', 'no traceback': 'Guard acquired: environment/x\nadapter_factory( mentioned in passing\n',
            'a real apply failure (initialize_stage frame)': good.replace(frame + adapter_line, '  File "/x/reference_stages.py", line 246, in run_stages\n    result = initialize_stage(a)\n'),
            'an apply frame after the adapter frame': good.replace('ValueError: ', '  File "/x/reference_runtime.py", line 9, in apply\n    pass\nValueError: ', 1),
            'two tracebacks': good + 'Traceback (most recent call last):\n  File "/x/y.py", line 1, in z\n    q\nValueError: again\n',
            'output before the traceback': good.replace('Traceback (most recent call last):', '{"initialization_executed": true}\nTraceback (most recent call last):', 1),
            'no guard line first': good.split('\n', 1)[1],
            'the adapter text on the wrong line': good.replace('adapter = adapter_factory(', 'note = adapter_factory('),
            'a different function raising': good.replace('in run_stages', 'in other_function'),
            'a frame outside the adapter files': good.replace('reference_first_run.py", line 215, in __init__', 'reference_postgres.py", line 215, in __init__'),
            'trailing output after the guard release': good + 'terraform apply started\n',
            'text after the exception that is not a guard release': good.replace('Guard released: environment/sandboxkit', 'Applying...'),
            'truncated at the traceback': good.split('  File', 1)[0],
            'truncated mid frames': good.split('    raise ValueError', 1)[0],
            'an unparsable frame': good.replace('line 230, in run_stages', 'line x, in run_stages'),
            'a lambda frame': good.replace('in __init__', 'in <lambda>'),
            'module frame changed': good.replace('line 466, in <module>', 'line 466, in module'),
        }
        for name, text in cases.items():
            self.assertNotEqual(text, good, name) if isinstance(text, str) and len(text) > 200 else None
            self.assertFalse(recovery.stage_failed_before_apply(text), name)

    def test_the_pass_after_the_fix_is_not_a_repeat_but_a_real_repeated_apply_still_is(self):
        signatures = {1: 'a', 2: 'b', 4: 'c', 6: 'd', 7: 'e', 8: 'f', 9: 'z', 10: 'z'}
        self.assertEqual(recovery.stop_decision(11, signatures, frozenset(), frozenset({3, 5}), 15)['reason'], 'repeated_failure_signature')               # as found
        self.assertEqual(recovery.stop_decision(11, signatures, frozenset(), frozenset({3, 5, 9, 10}), 15), {'allowed': True, 'reason': 'within_limit'})
        self.assertEqual(recovery.stop_decision(11, {**signatures, 7: 'f'}, frozenset(), frozenset({3, 5, 9, 10}), 15)['reason'], 'repeated_failure_signature')

    def test_failed_before_apply_reads_the_retained_stage_log_and_fails_closed(self):
        import chain_stage_output
        logs = {9: self.BEFORE_APPLY.encode(), 8: self.BEFORE_APPLY.replace('adapter = adapter_factory(', 'result = initialize_stage(').encode()}
        def fake_read(environment, chain_id, stage, kind, number, name, *, store):
            if number not in logs:
                raise RuntimeError('missing')
            self.assertEqual((stage, kind, name), ('mosip', 'diagnostics', 'stage.log'))
            return logs[number]
        original = chain_stage_output.read
        chain_stage_output.read = fake_read
        try:
            self.assertEqual(recovery.failed_before_apply('e', 'chain-1', [7, 8, 9], store=None), frozenset({9}))
        finally:
            chain_stage_output.read = original

    def test_retained_diagnostics_are_read_from_the_version_listing_and_an_incomplete_listing_fails_closed(self):
        class Client:
            def __init__(self, pages): self.pages, self.calls = list(pages), []
            def list_object_versions(self, **kw):
                self.calls.append(kw)
                return self.pages.pop(0)
        class Store:
            bucket, account_id = 'b', '1'
            def __init__(self, pages): self.client = Client(pages)
        key = 'environments/e/chains/chain-123456/mosip/diagnostics/2/findings.json'
        self.assertTrue(recovery.diagnostics_retained('e', 'chain-123456', 2, store=Store([{'Versions': [{'Key': key}], 'IsTruncated': False}])))
        self.assertFalse(recovery.diagnostics_retained('e', 'chain-123456', 2, store=Store([{'Versions': [], 'IsTruncated': False}])))
        again = Store([{'Versions': [], 'IsTruncated': True, 'NextKeyMarker': 'k', 'NextVersionIdMarker': 'v'}, {'Versions': [{'Key': key}], 'IsTruncated': False}])
        self.assertTrue(recovery.diagnostics_retained('e', 'chain-123456', 2, store=again))
        self.assertEqual(again.client.calls[1]['KeyMarker'], 'k')
        endless = Store([{'Versions': [], 'IsTruncated': True, 'NextKeyMarker': 'k', 'NextVersionIdMarker': 'v'}] * 6)
        with self.assertRaises(recovery.RecoveryRefused):
            recovery.diagnostics_retained('e', 'chain-123456', 2, store=endless)

    def test_a_repeated_signature_stops_further_passes(self):
        self.assertEqual(recovery.stop_decision(3, {1: 'a', 2: 'a'}), {'allowed': False, 'reason': 'repeated_failure_signature'})
        self.assertTrue(recovery.stop_decision(3, {1: 'a', 2: 'b'})['allowed'])

    def test_only_attempts_that_reached_the_apply_count_against_the_limit_and_the_diagnostic_path_allows_fifteen(self):
        sig = {n: 's%d' % n for n in range(1, 20)}
        self.assertTrue(recovery.stop_decision(6, sig, frozenset(), frozenset({3, 5}))['allowed'])                       # live: three passes, two never-applied attempts
        self.assertEqual(recovery.stop_decision(7, sig, frozenset(), frozenset())['reason'], 'recovery_limit')          # six applied attempts: limit 4
        self.assertTrue(recovery.stop_decision(7, sig, frozenset(), frozenset(), recovery.DEV_RECOVERY_PASSES)['allowed'])   # diagnostic path
        self.assertTrue(recovery.stop_decision(16, sig, frozenset(), frozenset(), recovery.DEV_RECOVERY_PASSES)['allowed'])
        self.assertEqual(recovery.stop_decision(17, sig, frozenset(), frozenset(), recovery.DEV_RECOVERY_PASSES)['reason'], 'recovery_limit')

    def test_four_passes_is_a_hard_limit(self):
        sig = {n: chr(96 + n) for n in range(1, 7)}
        self.assertTrue(recovery.stop_decision(5, sig)['allowed'])      # recovery pass 4
        self.assertEqual(recovery.stop_decision(6, sig)['reason'], 'recovery_limit')

    def test_attempt_one_is_not_a_recovery(self):
        with self.assertRaises(recovery.RecoveryRefused):
            recovery.stop_decision(1, {})


class AuthorizationAndClaimTests(gate_tests.GateTests):
    """Reuses the gate fixtures with the MOSIP stage."""

    def test_the_authorization_bounds_mosip_recovery_passes_at_four(self):
        applied = ['planned', 'authorized', 'applying', 'failed']
        gate_tests.Chain.stages = {'mosip': [applied] * 5}
        self.refused('scope', stage='mosip', action='plan')
        gate_tests.Chain.stages = {'mosip': [applied] * 4}
        self.assertEqual(self.gate(stage='mosip', action='plan')['attempt'], 5)
        gate_tests.Chain.stages = {'mosip': [applied, applied, ['planned', 'expired'], applied, ['planned', 'expired']]}      # the live chain: only three were passes
        self.assertEqual(self.gate(stage='mosip', action='plan')['attempt'], 6)

    def test_a_failed_attempts_claim_and_digests_cannot_be_replayed(self):
        gate_tests.Chain.stages = {'mosip': [['planned', 'authorized', 'failed']]}
        self.refused('plan_required', stage='mosip', action='deploy', review_sha256=gate_tests.REVIEW,
                     plan_sha256=gate_tests.PLAN, review_issued_at=gate_tests.NOW)
        gate_tests.Chain.stages = {'mosip': [['planned', 'authorized', 'failed'], ['planned']]}
        claims = gate_tests.Claims()
        result = self.gate(stage='mosip', action='deploy', claims=claims, review_sha256='d' * 64, plan_sha256='e' * 64,
                           review_issued_at=gate_tests.NOW)
        self.assertEqual((result['attempt'], claims.claimed[0]['attempt'], claims.claimed[0]['review_sha256']), (2, 2, 'd' * 64))

    def test_a_second_claim_for_the_same_attempt_is_refused(self):
        gate_tests.Chain.stages = {'mosip': [['planned', 'authorized', 'failed'], ['planned']]}
        self.refused('claim', stage='mosip', action='deploy', claims=gate_tests.Claims(fail=True), review_sha256='d' * 64,
                     plan_sha256='e' * 64, review_issued_at=gate_tests.NOW)


for _name in [n for n in dir(gate_tests.GateTests) if n.startswith('test_')]:
    setattr(AuthorizationAndClaimTests, _name, None)  # run only this class's own tests


def needs(**results):
    out = {}
    for suffix, number in final.PASSES:
        out['mosip_apply' + suffix] = {'result': results.get('apply' + suffix, 'skipped')}
        out['mosip_review' + suffix] = {'outputs': {'attempt': str(number + 1), 'review_sha256': str(number) * 64,
                                                    'bundle_sha256': 'f' * 64}}
    return out


class FinalSelectionTests(unittest.TestCase):
    def test_the_initial_pass_is_used_when_it_succeeds(self):
        self.assertEqual(final.pick(needs(apply='success'))['attempt'], '1')

    def test_the_succeeded_recovery_pass_supplies_its_own_digests(self):
        picked = final.pick(needs(apply='failure', apply_r1='failure', apply_r2='success'))
        self.assertEqual((picked['attempt'], picked['review_sha256'], picked['recovery_passes']), ('3', '2' * 64, '2'))

    def test_no_success_or_a_mismatched_attempt_refuses(self):
        with self.assertRaises(ValueError):
            final.pick(needs(apply='failure', apply_r1='failure'))
        bad = needs(apply_r1='success')
        bad['mosip_review_r1']['outputs']['attempt'] = '1'
        with self.assertRaises(ValueError):
            final.pick(bad)


class WorkflowGraphTests(unittest.TestCase):
    def job(self, name):
        match = re.search(r'^  %s:\n(.*?)(?=^  [a-z_0-9]+:\n)' % re.escape(name), WORKFLOW, re.S | re.M)
        self.assertIsNotNone(match, name)
        return match.group(1)

    def test_exactly_four_recovery_passes_exist(self):
        self.assertEqual(len(re.findall(r'^  mosip_apply_r\d:\n', WORKFLOW, re.M)), 4)
        self.assertNotIn('mosip_apply_r5', WORKFLOW)

    def test_each_pass_reviews_plans_and_applies_with_its_own_outputs_only(self):
        for k in range(1, 5):
            r = '_r%d' % k
            self.assertIn('needs.mosip_review%s.outputs.review_sha256' % r, self.job('mosip_plan' + r))
            apply = self.job('mosip_apply' + r)
            for ref in ('mosip_plan%s.outputs.plan_sha256' % r, 'mosip_plan%s.outputs.review_sha256' % r,
                        'mosip_review%s.outputs.review_issued_at' % r):
                self.assertIn(ref, apply)
            for earlier in re.findall(r'needs\.(mosip_(?:review|plan)(?:_r\d)?)\.', apply):
                self.assertTrue(earlier.endswith(r), 'pass %d reuses %s' % (k, earlier))

    def test_a_pass_starts_only_after_the_previous_apply_failed(self):
        previous = 'mosip_apply'
        for k in range(1, 5):
            review = self.job('mosip_review_r%d' % k)
            self.assertIn("needs.%s.result == 'failure'" % previous, review)
            previous = 'mosip_apply_r%d' % k

    def test_verification_and_later_stages_follow_the_selected_pass(self):
        self.assertNotRegex(self.job('verify'), r'needs\.mosip_review\.')
        self.assertNotRegex(self.job('vpn_journey'), r'needs\.mosip_review\.')
        for name in ('teardown_review', 'inventory'):
            for job in ['mosip_final'] + ['mosip_apply_r%d' % k for k in range(1, 5)]:
                self.assertIn(job, self.job(name))

    def test_every_job_after_a_possible_mosip_failure_carries_an_explicit_status_condition(self):
        """GitHub's default condition skips a job when any job upstream of it failed, so a recovery job and everything
        after it would be skipped (live: chain 44780169949 skipped mosip_plan_r1 after mosip_apply failed). Each such job
        needs its own status function and must still not run on a cancelled run or when its direct need did not succeed."""
        names = (['mosip_final', 'verify', 'pause_review', 'pause_plan', 'pause_apply', 'resume_review', 'resume_plan',
                  'resume_apply', 'vpn_journey'] +
                 ['mosip_%s_r%d' % (kind, k) for k in range(1, 5) for kind in ('review', 'plan', 'apply')])
        for name in names:
            with self.subTest(job=name):
                condition = re.search(r'^    if: (.*)$', self.job(name), re.M)
                self.assertIsNotNone(condition, name)
                self.assertIn('!cancelled()', condition.group(1))
                self.assertRegex(condition.group(1), r"needs\.\w+\.result == '(success|failure)'")
        # a plan or apply pass needs its own direct predecessor to have succeeded
        for k in range(1, 5):
            self.assertIn("needs.mosip_review_r%d.result == 'success'" % k, self.job('mosip_plan_r%d' % k))
            self.assertIn("needs.mosip_plan_r%d.result == 'success'" % k, self.job('mosip_apply_r%d' % k))
        self.assertIn("needs.verify.result == 'success'", self.job('pause_review'))
        self.assertIn("needs.resume_apply.result == 'success'", self.job('vpn_journey'))

    def test_recovery_runs_the_stop_rule_and_the_postgres_check_on_every_mosip_apply(self):
        plan = (KIT / '.github/workflows/sandbox-kit-chain-cluster-plan.yml').read_text()
        apply = (KIT / '.github/workflows/sandbox-kit-chain-cluster-apply.yml').read_text()
        self.assertLess(plan.index('mosip_recovery.py'), plan.index('chain_gate.py'))
        self.assertLess(apply.index('postgres_readiness.py'), apply.index('reference_stages.py --action "$ACTION"'))
        self.assertIn("inputs.stage == 'mosip'", apply[apply.index('postgres_readiness.py') - 400:apply.index('postgres_readiness.py')])


if __name__ == '__main__':
    unittest.main()

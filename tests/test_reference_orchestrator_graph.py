"""Simulate the orchestrator's job graph with GitHub's rules for `needs`, `if`, `always()` and `!cancelled()`.

The workflow cannot run here, so its job conditions are evaluated for the scenarios that matter: the selection chain must
behave exactly as before, the reference chain must run its extra stages in order, and teardown, inventory and release must
run after any failure.
"""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
PATH = KIT / '.github/workflows/sandbox-kit-orchestrator.yml'


def load():
    out = subprocess.run(['ruby', '-ryaml', '-rjson', '-e', 'puts JSON.dump(YAML.load_file(ARGV[0]))', str(PATH)],
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def needs_of(job):
    value = job.get('needs', [])
    return [value] if isinstance(value, str) else list(value)


def evaluate(expression, results, outputs, inputs):
    """Evaluate a GitHub `if` expression of the forms this workflow uses."""
    text = expression.strip()
    if text.startswith('${{') and text.endswith('}}'):
        text = text[3:-2].strip()
    text = text.replace('!cancelled()', 'True').replace('always()', 'True')
    text = re.sub(r'needs\.(\w+)\.result', lambda m: repr(results.get(m.group(1), 'skipped')), text)
    text = re.sub(r'needs\.(\w+)\.outputs\.(\w+)', lambda m: repr(outputs.get((m.group(1), m.group(2)), '')), text)
    text = re.sub(r'inputs\.(\w+)', lambda m: repr(inputs.get(m.group(1), '')), text)
    text = text.replace('github.run_attempt', repr(inputs.get('run_attempt', '1')))
    text = text.replace('&&', ' and ').replace('||', ' or ')
    text = re.sub(r'!(?!=)', ' not ', text)
    return bool(eval(text, {'__builtins__': {}}, {}))


def ancestors(jobs, name):
    seen, stack = set(), list(needs_of(jobs[name]))
    while stack:
        n = stack.pop()
        if n not in seen:
            seen.add(n)
            stack.extend(needs_of(jobs[n]))
    return seen


def simulate(workflow, inputs, outputs, fail=(), start_ok=True):
    jobs = workflow['jobs']
    results = {}
    order = []

    def ready(name):
        return all(n in results for n in needs_of(jobs[name]))
    pending = list(jobs)
    guard = 0
    while pending and guard < 1000:
        guard += 1
        progressed = False
        for name in list(pending):
            job = jobs[name]
            if not ready(name):
                continue
            pending.remove(name)
            progressed = True
            expression = job.get('if')
            # GitHub's implicit success() looks at every job in the dependency chain, not only the direct needs;
            # run 44855207466 skipped platform_plan because an ancestor (obs_apply) was skipped.
            deps_ok = all(results[n] == 'success' for n in ancestors(jobs, name))
            if expression is None:
                run = deps_ok
            else:
                explicit = any(word in str(expression) for word in ('always()', '!cancelled()', 'failure()'))
                run = evaluate(str(expression), results, outputs, inputs) and (explicit or deps_ok)
            if not run:
                results[name] = 'skipped'
            else:
                results[name] = 'failure' if name in fail else 'success'
                order.append(name)
        if not progressed:
            break
    return results, order


class GraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('ruby'):
            raise unittest.SkipTest('ruby is needed to read the workflow')
        cls.workflow = load()
        cls.jobs = cls.workflow['jobs']

    def run_graph(self, reference, diagnostic='none', fail=(), esignet='false'):
        inputs = {'operation': 'start', 'diagnostic': diagnostic}
        outputs = {('authorize_start', 'reference'): 'true' if reference else 'false',
                   ('authorize_start', 'esignet_enabled'): esignet}
        return simulate(self.workflow, inputs, outputs, fail)

    def test_every_needed_job_exists_and_every_output_used_is_from_a_listed_need(self):
        text = PATH.read_text()
        for name, job in self.jobs.items():
            for need in needs_of(job):
                self.assertIn(need, self.jobs, name)
            body = json.dumps(job)
            for used in set(re.findall(r'needs\.(\w+)\.', body)):
                self.assertIn(used, needs_of(job) + [name], '%s reads needs.%s without listing it' % (name, used))

    def test_the_selection_chain_is_unchanged_by_the_reference_jobs(self):
        results, order = self.run_graph(reference=False)
        for skipped in ('net_diag_hosts', 'net_diag_platform', 'obs_review', 'obs_plan', 'obs_apply', 'ranch_review', 'ranch_plan', 'ranch_apply'):
            self.assertEqual(results[skipped], 'skipped', skipped)
        for ran in ('capacity_apply', 'hosts_inspect', 'platform_review', 'platform_apply', 'mosip_review', 'mosip_apply', 'mosip_final', 'verify',
                    'pause_review', 'resume_apply', 'vpn_journey', 'teardown_apply', 'inventory', 'abandon'):
            self.assertEqual(results[ran], 'success', ran)
        self.assertLess(order.index('hosts_inspect'), order.index('platform_review'))

    def test_the_reference_chain_runs_observation_then_rancher_then_platform_then_mosip_in_order(self):
        results, order = self.run_graph(reference=True)
        sequence = ['hosts_inspect', 'obs_review', 'obs_plan', 'obs_apply', 'ranch_review', 'ranch_plan', 'ranch_apply',
                    'platform_review', 'platform_plan', 'platform_apply', 'mosip_review', 'mosip_plan', 'mosip_apply', 'mosip_final', 'verify']
        self.assertEqual([results[n] for n in sequence], ['success'] * len(sequence))
        self.assertEqual([n for n in order if n in sequence], sequence)
        self.assertEqual(results['net_diag_hosts'], 'skipped')
        # Pause, resume and the journey run for the reference profile exactly as for selection, after verify.
        for ran in ('pause_review', 'pause_plan', 'pause_apply', 'resume_review', 'resume_plan', 'resume_apply', 'vpn_journey'):
            self.assertEqual(results[ran], 'success', ran)
        self.assertLess(order.index('verify'), order.index('pause_review'))
        self.assertLess(order.index('resume_apply'), order.index('vpn_journey'))
        for closing in ('teardown_review', 'teardown_plan', 'teardown_apply', 'inventory', 'abandon'):
            self.assertEqual(results[closing], 'success', closing)

    def test_a_reference_stage_failure_stops_the_stages_after_it_and_still_tears_down_inventories_and_releases(self):
        for failing, skipped in (('obs_apply', ['ranch_review', 'platform_review', 'mosip_review']),
                                 ('ranch_apply', ['platform_review', 'mosip_review']),
                                 ('platform_apply', ['mosip_review', 'verify'])):
            results, _ = self.run_graph(reference=True, fail=(failing,))
            with self.subTest(failing=failing):
                self.assertEqual(results[failing], 'failure')
                for name in skipped:
                    self.assertEqual(results[name], 'skipped', name)
                for closing in ('teardown_review', 'teardown_plan', 'teardown_apply', 'inventory', 'abandon'):
                    self.assertEqual(results[closing], 'success', closing)

    def test_a_reference_plan_failure_before_any_apply_is_also_cleaned_up(self):
        for failing in ('obs_plan', 'ranch_review', 'ranch_plan'):
            results, _ = self.run_graph(reference=True, fail=(failing,))
            with self.subTest(failing=failing):
                self.assertEqual(results['platform_review'], 'skipped')
                self.assertEqual((results['teardown_apply'], results['inventory'], results['abandon']), ('success',) * 3)

    def test_a_reference_mosip_failure_runs_a_recovery_pass_that_asks_for_the_recovery_binding(self):
        results, _ = self.run_graph(reference=True, fail=('mosip_apply',))
        self.assertEqual((results['mosip_review_r1'], results['mosip_apply_r1'], results['mosip_final']), ('success',) * 3)
        self.assertEqual(results['verify'], 'success')
        for n in (1, 2, 3, 4):
            review = self.jobs['mosip_review_r%d' % n]
            self.assertEqual(review['with']['recovery'], 'true')
            self.assertIn('ranch_review.outputs.attempt', review['with']['rancher_attempt'])
        self.assertNotIn('recovery', self.jobs['mosip_review']['with'])

    @unittest.skipUnless('diagnostic' in load()['on']['workflow_dispatch']['inputs'], 'diagnostic dispatch is not part of the public surface')
    def test_the_diagnostic_runs_both_checkpoints_skips_mosip_and_tears_down_with_inventory_and_release(self):
        for reference in (False,):
            results, order = self.run_graph(reference=reference, diagnostic='network')
            self.assertEqual((results['net_diag_hosts'], results['net_diag_platform']), ('success', 'success'))
            self.assertLess(order.index('hosts_inspect'), order.index('net_diag_hosts'))
            self.assertLess(order.index('net_diag_hosts'), order.index('platform_review'))     # sequential on the VPN, never racing
            self.assertLess(order.index('platform_apply'), order.index('net_diag_platform'))
            self.assertLess(order.index('net_diag_platform'), order.index('teardown_review'))   # teardown waits for the series
            for skipped in ('mosip_review', 'mosip_plan', 'mosip_apply', 'mosip_final', 'verify', 'pause_review', 'vpn_journey'):
                self.assertEqual(results[skipped], 'skipped', skipped)
            for closing in ('teardown_review', 'teardown_plan', 'teardown_apply', 'inventory', 'abandon'):
                self.assertEqual(results[closing], 'success', closing)

    @unittest.skipUnless('diagnostic' in load()['on']['workflow_dispatch']['inputs'], 'diagnostic dispatch is not part of the public surface')
    def test_mosip_failure_mode_reaches_mosip_and_takes_the_diagnostic_only_after_a_failed_first_apply(self):
        for reference in (False, True):
            clean, _ = self.run_graph(reference=reference, diagnostic='mosip-failure')
            self.assertEqual(clean['net_diag_mosip'], 'skipped')                 # nothing failed, so nothing is probed
            self.assertEqual((clean['mosip_apply'], clean['verify'], clean['inventory']), ('success',) * 3)
            self.assertEqual((clean['net_diag_hosts'], clean['net_diag_platform']), ('skipped', 'skipped'))
            results, order = self.run_graph(reference=reference, diagnostic='mosip-failure', fail=('mosip_apply',))
            self.assertEqual(results['net_diag_mosip'], 'success')
            self.assertLess(order.index('mosip_apply'), order.index('net_diag_mosip'))
            self.assertLess(order.index('net_diag_mosip'), order.index('mosip_review_r1'))   # before the recovery pass, never racing it on the VPN
            self.assertEqual((results['mosip_apply_r1'], results['mosip_final'], results['verify']), ('success',) * 3)
            for closing in ('teardown_review', 'teardown_plan', 'teardown_apply', 'inventory', 'abandon'):
                self.assertEqual(results[closing], 'success', closing)

    @unittest.skipUnless('diagnostic' in load()['on']['workflow_dispatch']['inputs'], 'diagnostic dispatch is not part of the public surface')
    def test_the_mosip_diagnostic_never_changes_recovery_the_stop_rule_or_teardown(self):
        # It is not a gate: failing, and every recovery pass failing too, still ends in reviewed teardown, inventory and release.
        results, _ = self.run_graph(reference=False, diagnostic='mosip-failure', fail=('mosip_apply', 'net_diag_mosip'))
        self.assertEqual(results['net_diag_mosip'], 'failure')
        self.assertEqual((results['mosip_review_r1'], results['mosip_apply_r1']), ('success', 'success'))
        self.assertEqual((results['teardown_apply'], results['inventory'], results['abandon']), ('success',) * 3)
        every = ('mosip_apply', 'mosip_apply_r1', 'mosip_apply_r2', 'mosip_apply_r3', 'mosip_apply_r4', 'net_diag_mosip')
        results, order = self.run_graph(reference=False, diagnostic='mosip-failure', fail=every)
        self.assertEqual(results['mosip_final'], 'skipped')
        self.assertEqual(order.count('net_diag_mosip'), 1)                         # once, after the first failure only
        self.assertEqual((results['teardown_apply'], results['inventory'], results['abandon']), ('success',) * 3)
        # The readiness gate is still the apply: the diagnostic does not supply, replace or skip it.
        self.assertIn('net_diag_mosip', needs_of(self.jobs['mosip_review_r1']))      # recovery waits for the evidence, never races it
        self.assertNotIn('net_diag_mosip', needs_of(self.jobs['mosip_apply']))
        self.assertNotIn('net_diag_mosip', needs_of(self.jobs['mosip_final']))
        self.assertIn('net_diag_mosip', needs_of(self.jobs['teardown_review']))
        self.assertIn('net_diag_mosip', needs_of(self.jobs['inventory']))

    def test_the_routing_diagnostic_runs_only_after_a_journey_or_verify_failure_before_teardown_and_never_gates_it(self):
        for reference in (False, True):
            clean, _ = self.run_graph(reference=reference)
            self.assertEqual(clean['routing_diag'], 'skipped')                   # nothing failed, so nothing is read
            for failing in ('vpn_journey', 'verify'):
                with self.subTest(reference=reference, failing=failing):
                    results, order = self.run_graph(reference=reference, fail=(failing,))
                    self.assertEqual(results['routing_diag'], 'success')
                    self.assertLess(order.index(failing), order.index('routing_diag'))
                    self.assertLess(order.index('routing_diag'), order.index('teardown_review'))      # the cluster is still up when it reads
                    for closing in ('teardown_review', 'teardown_plan', 'teardown_apply', 'inventory', 'abandon'):
                        self.assertEqual(results[closing], 'success', closing)
        # Even a failing diagnostic changes nothing: teardown, inventory and release still run.
        results, _ = self.run_graph(reference=True, fail=('vpn_journey', 'routing_diag'))
        self.assertEqual(results['routing_diag'], 'failure')
        self.assertEqual((results['teardown_apply'], results['inventory'], results['abandon']), ('success',) * 3)
        for gated in ('teardown_review', 'inventory', 'chain_evidence'):
            self.assertIn('routing_diag', needs_of(self.jobs[gated]))
        for upstream in ('vpn_journey', 'verify', 'mosip_final', 'resume_apply', 'pause_apply'):
            self.assertNotIn('routing_diag', needs_of(self.jobs[upstream]))
        self.assertEqual(self.jobs['routing_diag']['with']['checkpoint'], 'routing')

    def drill(self, fail=()):
        return simulate(self.workflow, {'operation': 'lock-drill', 'diagnostic': 'none'}, {}, fail)

    def test_the_lock_drill_runs_its_phases_in_order_and_nothing_else_and_start_never_runs_it(self):
        results, order = self.drill()
        phases = ['drill_precheck', 'drill_hold_foreign', 'drill_check_refusal', 'drill_hold_own', 'drill_check_release', 'drill_cleanup']
        self.assertEqual([n for n in order if n.startswith('drill_')], phases)
        self.assertEqual({n for n, r in results.items() if r == 'success'}, set(phases) | {'resolve_profile'})          # no chain stage, no teardown
        start, _ = self.run_graph(reference=False)
        for name in phases:
            self.assertEqual(start[name], 'skipped', name)

    def test_a_failed_drill_phase_stops_the_later_phases_but_the_cleanup_always_runs(self):
        for failing in ('drill_precheck', 'drill_hold_foreign', 'drill_check_refusal', 'drill_hold_own'):
            results, order = self.drill(fail=(failing,))
            phases = ['drill_precheck', 'drill_hold_foreign', 'drill_check_refusal', 'drill_hold_own', 'drill_check_release']
            later = phases[phases.index(failing) + 1:]
            with self.subTest(failing=failing):
                self.assertTrue(all(results[n] == 'skipped' for n in later))
                self.assertEqual(results['drill_cleanup'], 'success')
        # The closing phases are named so the reconciliation's own-job prefix excludes only them.
        text = (KIT / '.github/workflows/sandbox-kit-chain-lock-drill.yml').read_text()
        self.assertEqual(text.count('--own-job-prefix drill_check'), 2)

    def test_the_chain_evidence_job_runs_after_everything_and_its_failure_changes_nothing(self):
        for fail in ((), ('chain_evidence',), ('mosip_apply', 'chain_evidence')):
            for reference in (False, True):
                results, order = self.run_graph(reference=reference, diagnostic='mosip-failure', fail=fail)
                with self.subTest(fail=fail, reference=reference):
                    self.assertEqual(order[-1], 'chain_evidence')                       # last: after teardown, inventory and release
                    for closing in ('teardown_review', 'teardown_plan', 'teardown_apply', 'inventory', 'abandon'):
                        self.assertEqual(results[closing], 'success', closing)
                        self.assertLess(order.index(closing), order.index('chain_evidence'))
        start_only, _ = self.run_graph(reference=False)
        self.assertEqual(start_only['chain_evidence'], 'success')
        status = simulate(self.workflow, {'operation': 'status', 'diagnostic': 'none'}, {}, ())[0]
        self.assertEqual(status['chain_evidence'], 'skipped')                          # not part of status, cancel or resume

    def test_the_mosip_diagnostic_runs_in_no_other_mode(self):
        for mode in ('none', 'network'):
            results, _ = self.run_graph(reference=False, diagnostic=mode, fail=('mosip_apply',))
            self.assertEqual(results['net_diag_mosip'], 'skipped', mode)

    def test_a_failing_diagnostic_never_stops_the_chain_or_its_teardown(self):
        for failing in ('net_diag_hosts', 'net_diag_platform'):
            results, _ = self.run_graph(reference=False, diagnostic='network', fail=(failing,))
            with self.subTest(failing=failing):
                self.assertEqual(results['platform_apply'], 'success')
                self.assertEqual((results['teardown_apply'], results['inventory'], results['abandon']), ('success',) * 3)

    def test_the_diagnostic_is_off_by_default_and_changes_nothing_when_off(self):
        self.assertNotIn('diagnostic', self.workflow['on']['workflow_dispatch']['inputs'])
        results, _ = self.run_graph(reference=False, diagnostic='none')
        self.assertEqual((results['net_diag_hosts'], results['net_diag_platform']), ('skipped', 'skipped'))

    def test_teardown_and_inventory_wait_for_every_job_that_can_touch_the_environment(self):
        touching = [n for n in self.jobs if re.match(r'(capacity|hosts|obs|ranch|platform|mosip|net_diag)_', n) and not n.startswith('capacity_review')]
        for closing in ('teardown_review', 'inventory'):
            missing = [n for n in touching if n not in needs_of(self.jobs[closing]) and n not in ('hosts_inspect_x',)]
            self.assertEqual([m for m in missing if m not in ('capacity_review',)], [], closing)

    def test_cancel_still_reaches_the_same_cleanup_because_the_closing_jobs_use_always(self):
        for closing in ('teardown_review', 'teardown_plan', 'teardown_apply', 'inventory', 'abandon'):
            self.assertIn('always()', self.jobs[closing]['if'], closing)

    def test_the_reference_start_is_accepted_and_the_refusal_mechanism_remains_for_any_unsupported_profile(self):
        import importlib
        sys.path.insert(0, str(KIT / 'scripts/operations'))
        sys.path.insert(0, str(KIT / 'scripts/implementation'))
        dispatch = importlib.import_module('chain_authorization_dispatch')
        self.assertNotIn('rdi-reference', dispatch.BROWSER_FLOW_UNSUPPORTED)             # every reference stage below is wired and simulated
        source = (KIT / 'scripts/operations/chain_authorization_dispatch.py').read_text()
        self.assertIn('profile_not_supported_by_browser_flow', source)                  # the guard itself is kept
        for job in ('hosts_review', 'obs_review', 'ranch_review', 'platform_review', 'mosip_review', 'verify', 'pause_review',
                    'resume_review', 'vpn_journey', 'teardown_review', 'inventory', 'abandon'):
            self.assertIn(job, self.jobs)


if __name__ == '__main__':
    unittest.main()

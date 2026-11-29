"""The recovery stop rule looks past an earlier attempt that is PROVEN to have changed nothing, and past nothing else.

REAL: mosip_recovery.stop_decision, plan_changes_nothing, unchanged_attempts, main's wiring. SIMULATED: the retained evidence reader and the stores."""
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_stage_output
import mosip_recovery as mr


def plan(*actions, mode='managed'):
    return {'resource_changes': [{'mode': mode, 'type': 'helm_release', 'address': 'r%d' % i, 'change': {'actions': list(a)}} for i, a in enumerate(actions)]}


NOOP = ('no-op',)


class Rule(unittest.TestCase):
    def test_two_identical_failures_stop_the_next_pass_unless_the_second_is_proven_unchanged(self):
        sigs = {1: 'a', 2: 'a'}
        self.assertEqual(mr.stop_decision(3, sigs), {'allowed': False, 'reason': 'repeated_failure_signature'})
        self.assertEqual(mr.stop_decision(3, sigs, unchanged=frozenset({2})), {'allowed': True, 'reason': 'within_limit'})

    def test_a_changed_attempt_is_a_real_retry_and_is_never_looked_past(self):
        self.assertEqual(mr.stop_decision(3, {1: 'a', 2: 'a'}, unchanged=frozenset())['reason'], 'repeated_failure_signature')
        self.assertEqual(mr.stop_decision(4, {1: 'a', 2: 'a', 3: 'a'}, unchanged=frozenset({3}))['reason'], 'repeated_failure_signature')   # 1 and 2 still repeat
        self.assertEqual(mr.stop_decision(4, {1: 'a', 2: 'a', 3: 'a'}, unchanged=frozenset({2, 3}))['reason'], 'repeated_unchanged_attempts')   # one re-verification pass is allowed, never a chain
        self.assertEqual(mr.stop_decision(4, {1: 'a', 2: 'b', 3: 'b'}, unchanged=frozenset({2}))['reason'], 'within_limit')      # 1 and 3 differ once 2 is looked past

    def test_an_unchanged_attempt_still_counts_toward_the_pass_limit(self):
        self.assertEqual(mr.stop_decision(3, {1: 'a', 2: 'a'}, limit=1, unchanged=frozenset({2})), {'allowed': False, 'reason': 'recovery_limit'})
        self.assertEqual(mr.stop_decision(5, {1: 'a', 2: 'a', 3: 'a', 4: 'a'}, limit=3, unchanged=frozenset({2, 3, 4}))['reason'], 'recovery_limit')

    def test_the_other_rules_are_unchanged(self):
        self.assertTrue(mr.stop_decision(2, {1: 'a'})['allowed'])
        self.assertEqual(mr.stop_decision(2, {})['reason'], 'previous_failure_not_recorded')
        self.assertEqual(mr.stop_decision(3, {1: 'a'}, frozenset({2}))['reason'], 'previous_attempt_left_no_diagnostics_one_pass_allowed')
        self.assertEqual(mr.stop_decision(2, {1: 'a'}, unchanged=frozenset({1}))['reason'], 'previous_failure_not_recorded')     # nothing left to compare


RECOVERY = {'stages': {'mosip': {'mosip_completion_recovery': True}}}


class Proof(unittest.TestCase):
    def test_a_noop_terraform_plan_alone_is_not_proof_only_a_completion_recovery_pass_is(self):
        for proposed in ({'stages': {'mosip': {}}}, {'stages': {'mosip': {'mosip_completion_recovery': 'true'}}}, {'stages': {}}, {}, None, []):
            self.assertFalse(mr.is_completion_recovery(proposed), proposed)
        self.assertTrue(mr.is_completion_recovery(RECOVERY))

    def test_only_a_readable_plan_with_managed_resources_all_no_op_proves_nothing_changed(self):
        self.assertTrue(mr.plan_changes_nothing(plan(NOOP, NOOP, NOOP)))
        for bad in (plan(NOOP, ('create',)), plan(NOOP, ('update',)), plan(NOOP, ('delete', 'create')), plan(('delete',)), plan(NOOP, ('read',)), plan(), plan(NOOP, mode='data'),
                    {}, {'resource_changes': 'x'}, None, [], {'resource_changes': [None]}, {'resource_changes': [{'mode': 'managed'}]}):
            with self.subTest(bad=str(bad)[:60]):
                self.assertFalse(mr.plan_changes_nothing(bad))

    def test_unchanged_attempts_reads_each_retained_plan_and_skips_what_it_cannot_prove(self):
        proposed = {5: {'stages': {'mosip': {'mosip_completion_recovery': False}}}}
        plans = {2: plan(NOOP, NOOP), 3: plan(NOOP, ('create',)), 4: None, 5: plan(NOOP), 1: plan(NOOP)}
        def read(environment, chain_id, attempt, name, *, store):
            if plans.get(attempt) is None:
                raise KeyError('missing')
            if name == 'proposed-stage.json':
                return json.dumps(proposed.get(attempt, RECOVERY)).encode()
            self.assertEqual(name, 'prepared-plan.json')
            return json.dumps(plans[attempt]).encode()
        with mock.patch.object(mr, 'read_plan_file', read):
            found = mr.unchanged_attempts('e', 'chain-1', 7, store=object())
            self.assertEqual(found, frozenset({2}))                                    # 1 is the initial apply, 3 changed, 4 and 6 unreadable
            self.assertEqual(mr.unchanged_attempts('e', 'chain-1', 7, store=object(), not_applied=frozenset({2})), frozenset())
            self.assertEqual(mr.unchanged_attempts('e', 'chain-1', 2, store=object()), frozenset())
            why = {}
            mr.unchanged_attempts('e', 'chain-1', 7, store=object(), why=why)
            self.assertEqual(why[2], 'unchanged')
            self.assertTrue(why[3].startswith('plan_changes_something:'))
            self.assertTrue(why[4].startswith('plan_unreadable:'))
            self.assertTrue(why[5].startswith('not_a_completion_recovery_pass'))


class PlanReader(unittest.TestCase):
    """The real reader against the layout `chain_plan_evidence.retain` writes: the files and `plan-evidence.json` side by side under the plan prefix."""
    def store(self, tamper=None, drop_manifest=False):
        import hashlib
        import chain_stage_interface as csi
        prefix = csi.evidence_prefix('e', 'chain-1', 'mosip', 'plan', 2)
        files = {'prepared-plan.json': json.dumps(plan(NOOP, NOOP)).encode(), 'proposed-stage.json': json.dumps(RECOVERY).encode(), 'prepared.tfplan': b'binary'}
        manifest = {'files': {n: {'sha256': hashlib.sha256(d).hexdigest(), 'bytes': len(d)} for n, d in files.items()}}
        objects = {prefix + n: d for n, d in files.items()}
        if not drop_manifest:
            objects[prefix + 'plan-evidence.json'] = json.dumps(manifest).encode()
        if tamper:
            objects[prefix + tamper] = b'x' + objects[prefix + tamper]

        class Client:
            def get_object(self, **kw):
                import io
                return {'Body': io.BytesIO(objects[kw['Key']])}
        return type('S', (), {'bucket': 'b', 'account_id': '1', 'client': Client()})()

    def test_the_real_plan_layout_is_read_and_verified_and_proves_the_attempt_unchanged(self):
        store = self.store()
        self.assertTrue(mr.plan_changes_nothing(json.loads(mr.read_plan_file('e', 'chain-1', 2, 'prepared-plan.json', store=store))))
        why = {}
        self.assertEqual(mr.unchanged_attempts('e', 'chain-1', 3, store=store, why=why), frozenset({2}))
        self.assertEqual(why, {2: 'unchanged'})

    def test_a_tampered_or_unmanifested_file_is_not_trusted(self):
        for kw in ({'tamper': 'prepared-plan.json'}, {'drop_manifest': True}):
            store = self.store(**kw)
            with self.assertRaises(Exception):
                mr.read_plan_file('e', 'chain-1', 2, 'prepared-plan.json', store=store)
            why = {}
            self.assertEqual(mr.unchanged_attempts('e', 'chain-1', 3, store=store, why=why), frozenset())
            self.assertTrue(why[2].startswith('plan_unreadable:'))


class Wiring(unittest.TestCase):
    def run_main(self, unchanged):
        import chain_authorization_dispatch as dispatch
        import kit_environments as ke
        out = io.StringIO()
        with mock.patch.object(dispatch, 'authorization_store', return_value=object()), mock.patch.object(ke, 'load', return_value={}), \
                mock.patch.object(mr, 'read_signatures', return_value={1: 'a', 2: 'a'}), mock.patch.object(mr, 'never_applied', return_value=frozenset()), \
                mock.patch.object(mr, 'failed_before_apply', return_value=frozenset()), mock.patch.object(mr, 'diagnostics_retained', return_value=True), \
                mock.patch.object(mr, 'unchanged_attempts', return_value=frozenset(unchanged)), mock.patch('sys.stdout', out), mock.patch('sys.stderr', io.StringIO()):
            try:
                mr.main(['--environment', 'e', '--chain-id', 'chain-1', '--attempt', '3'])
                return 0, json.loads(out.getvalue().splitlines()[0])
            except SystemExit as stop:
                return stop.code, json.loads(out.getvalue().splitlines()[0])

    def test_main_passes_the_proven_unchanged_attempts_to_the_rule(self):
        self.assertEqual(self.run_main({2}), (0, {'allowed': True, 'reason': 'within_limit', 'unchanged_check': {}}))
        code, decision = self.run_main(set())
        self.assertEqual((code, decision['reason']), (2, 'repeated_failure_signature'))


if __name__ == '__main__':
    unittest.main()

"""Tests for generation-bound functional acceptance."""
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))

import runtime_acceptance as ra

SHA = 'a' * 40
PASS = {'steps': [{'name': 'request-otp', 'passed': True}, {'name': 'verify-otp', 'passed': True}]}
LOGIN = {'steps': [{'name': 'authorize', 'passed': True}, {'name': 'token', 'passed': True}]}


def state(sequence=10):
    return {'environment': 'e1', 'deployment_generation': 'gen-1', 'revision': SHA, 'sequence': sequence}


def make(profile='hackathon', caps=(), journeys=None, sequence=10):
    return ra.record('e1', profile, 'gen-1', SHA, list(caps), {'otp': PASS} if journeys is None else journeys,
                     sequence, 'environments/e1/chains/chain-1/environment/journey/1/')


def accepted(rec, current=None, caps=(), profile='hackathon'):
    return ra.is_accepted(rec, state=current or state(), commit=SHA, capabilities=list(caps), profile=profile)


class RuntimeAcceptanceTests(unittest.TestCase):
    def test_matrix(self):
        self.assertEqual(ra.required_journeys('hackathon', []), {'otp'})
        self.assertEqual(ra.required_journeys('hackathon', ['esignet', 'otp']), {'otp', 'esignet_login'})
        self.assertEqual(ra.required_journeys('rdi-reference', []), {'otp'})
        with self.assertRaises(ValueError):
            ra.required_journeys('rdi-reference', ['esignet'])

    def test_passing_journeys_accept_only_the_matching_state(self):
        rec = make()
        self.assertTrue(rec['runtime_accepted'])
        self.assertTrue(accepted(rec))

    def test_a_failing_step_or_missing_journey_leaves_it_false(self):
        failing = {'steps': [{'name': 'request-otp', 'passed': True}, {'name': 'verify-otp', 'passed': False}]}
        self.assertFalse(make(journeys={'otp': failing})['runtime_accepted'])
        self.assertFalse(make(journeys={})['runtime_accepted'])
        self.assertFalse(make(journeys={'otp': {'steps': []}})['runtime_accepted'])
        self.assertFalse(make(caps=['esignet'], journeys={'otp': PASS})['runtime_accepted'])
        self.assertTrue(make(caps=['esignet'], journeys={'otp': PASS, 'esignet_login': LOGIN})['runtime_accepted'])

    def test_later_chain_change_makes_the_record_stale(self):
        rec = make()
        self.assertFalse(accepted(rec, state(sequence=11)))

    def test_other_generation_commit_or_capability_change_reads_false(self):
        rec = make()
        other = state(); other['deployment_generation'] = 'gen-2'
        self.assertFalse(accepted(rec, other))
        other = state(); other['revision'] = 'b' * 40
        self.assertFalse(accepted(rec, other))
        self.assertFalse(ra.is_accepted(rec, state=state(), commit='b' * 40, capabilities=[], profile='hackathon'))
        self.assertFalse(accepted(rec, caps=['esignet']))

    def test_tampered_record_is_not_accepted(self):
        rec = make(journeys={'otp': {'steps': [{'name': 's', 'passed': False}]}})
        rec['runtime_accepted'] = True
        self.assertFalse(accepted(rec))
        rec = make()
        rec['extra'] = 1
        self.assertFalse(accepted(rec))


if __name__ == '__main__':
    unittest.main()

"""Tests for the reviewed abandon of a chain that holds nothing."""
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_abandon
import chain_ownership
import kit_environments as ke

SHA = 'a' * 40


class Store:
    client, bucket, account_id = object(), 'bucket', '123456789012'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/k'
    storage_protection_verifier = staticmethod(lambda: True)

    def __init__(self, actor='operator'):
        self.actor = actor

    def read(self, authorization_id):
        return {'id': 'chain-1', 'actor': self.actor}, 'v', 'd'


def state_with(stages):
    class State:
        def __init__(self, *args, **kwargs):
            pass

        def read(self):
            return {'deployment_generation': 'gen-1', 'revision': SHA, 'stages': stages}, 'e', 'v'
    return State


class Owner:
    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def release(self, **kwargs):
        if self.fail:
            raise chain_ownership.OwnershipConflict('not held')
        self.calls.append(kwargs)


class AbandonTests(unittest.TestCase):
    def setUp(self):
        self.config = ke.load()
        self.env = next(iter(self.config['environments']))
        self.actions = {'repository': self.config['github']['repository'],
                        'ref': 'refs/heads/' + self.config['github']['branch'],
                        'actor': 'operator', 'triggering_actor': 'operator'}

    def run_abandon(self, stages=None, owner=None, store=None, actions=None):
        return chain_abandon.run(self.env, 'chain-1', actions or self.actions, config=self.config,
                                 store=store or Store(), state_factory=state_with(stages or {}),
                                 ownership=owner or Owner())

    def test_an_untouched_chain_is_released_by_its_authorizing_actor(self):
        owner = Owner()
        result = self.run_abandon(owner=owner)
        self.assertEqual(result['status'], 'released')
        self.assertEqual(owner.calls[0]['deployment_generation'], 'gen-1')
        self.assertEqual(owner.calls[0]['authorization_id'], 'chain-1')

    def test_a_chain_that_applied_is_released_only_after_a_verified_teardown(self):
        applied = ['planned', 'authorized', 'applying', 'applied']
        for teardown, allowed in (([['planned', 'authorized', 'applying', 'applied', 'verified']], True),
                                  ([['planned', 'authorized', 'applying', 'applied']], False),
                                  ([['planned', 'authorized', 'applying', 'failed']], False),
                                  ([], False)):
            owner = Owner()
            stages = {'capacity': [applied]}
            if teardown:
                stages['teardown'] = teardown
            with self.subTest(teardown=teardown):
                if allowed:
                    self.assertEqual(self.run_abandon(stages=stages, owner=owner)['status'], 'released')
                    self.assertEqual(len(owner.calls), 1)
                else:
                    with self.assertRaises(chain_abandon.AbandonFailure):
                        self.run_abandon(stages=stages, owner=owner)
                    self.assertEqual(owner.calls, [])

    def test_another_actor_or_unregistered_ref_is_refused_before_any_release(self):
        for actions in ({**self.actions, 'actor': 'intruder'}, {**self.actions, 'triggering_actor': 'intruder'},
                        {**self.actions, 'ref': 'refs/heads/other'}):
            owner = Owner()
            with self.subTest(actions=actions), self.assertRaises(chain_abandon.AbandonFailure):
                self.run_abandon(owner=owner, actions=actions)
            self.assertEqual(owner.calls, [])

    def test_a_chain_that_started_applying_needs_teardown_not_abandon(self):
        for history in (['planned', 'authorized', 'applying'], ['planned', 'authorized', 'applying', 'failed'],
                        ['planned', 'authorized', 'applying', 'applied']):
            owner = Owner()
            with self.subTest(history=history), self.assertRaises(chain_abandon.AbandonFailure) as caught:
                self.run_abandon(stages={'capacity': [history]}, owner=owner)
            self.assertEqual(str(caught.exception), 'stages_present')
            self.assertEqual(owner.calls, [])

    def test_a_chain_that_only_planned_or_failed_before_applying_can_be_abandoned(self):
        for stages in ({'capacity': [['planned']]}, {'capacity': [['planned', 'authorized']]},
                       {'capacity': [['planned', 'failed'], ['planned', 'expired']]}):
            owner = Owner()
            with self.subTest(stages=stages):
                self.assertEqual(self.run_abandon(stages=stages, owner=owner)['status'], 'released')
                self.assertEqual(len(owner.calls), 1)

    def test_a_chain_that_does_not_hold_the_environment_fails_closed(self):
        with self.assertRaises(chain_abandon.AbandonFailure) as caught:
            self.run_abandon(owner=Owner(fail=True))
        self.assertEqual(str(caught.exception), 'release')


if __name__ == '__main__':
    unittest.main()

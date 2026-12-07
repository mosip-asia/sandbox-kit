"""The operator's newest publication intent decides whether `resume` publishes again."""
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import chain_state_store
import deployment_lifecycle as lifecycle


class FakeChain:
    """Applies the real transition rules to an in-memory state."""

    def __init__(self, stages=None):
        self.state = {'chain_id': 'c1', 'deployment_generation': 'g1', 'revision': 'a' * 40, 'stages': stages or {}}

    def read(self):
        return self.state, 'etag', None

    def transition(self, etag, *, chain_id, deployment_generation, revision, stage, attempt, status):
        attempts = self.state['stages'].setdefault(stage, [])
        if attempt == len(attempts) + 1:
            if status != 'planned' or (attempts and attempts[-1][-1] not in chain_state_store.ended(stage)):
                raise ValueError('new attempt')
            attempts.append([status])
        elif attempt == len(attempts) and status in chain_state_store.TRANSITIONS[attempts[-1][-1]]:
            attempts[-1].append(status)
        else:
            raise ValueError('illegal')


class PublicIntent(unittest.TestCase):
    def test_a_chain_that_never_recorded_an_intent_keeps_the_earlier_rule(self):
        self.assertFalse(lifecycle.public_entry_intended({'stages': {}}))

    def test_a_failed_first_publish_that_was_removed_is_not_brought_back_by_resume(self):
        real_shapes = {'public-entry': [['planned', 'authorized', 'applying', 'applied', 'verified'], ['planned', 'authorized', 'applying', 'failed'],
                                        ['planned', 'authorized', 'applying', 'applied', 'verified']]}
        chain = FakeChain(real_shapes)
        self.assertTrue(lifecycle.public_entry_intended(chain.state))   # nothing recorded: the earlier rule
        lifecycle.record_public_intent(chain, 'withdrawn')              # what the failed-publish cleanup now records
        self.assertFalse(lifecycle.public_entry_intended(chain.state))

    def test_settling_an_intent_stage_never_asks_for_plan_evidence(self):
        chain = FakeChain({'public-intent': [['planned', 'authorized', 'applying']]})
        found = {'chain': chain, 'chain_id': 'c1'}
        class NoStore:
            def __getattr__(self, name):
                raise AssertionError('the intent stage uploads no evidence')
        settled = lifecycle.settle_open('env', found, NoStore(), 'public-intent')
        self.assertEqual(settled, [{'attempt': 1, 'was': 'applying', 'now': 'failed'}])
        self.assertFalse(lifecycle.public_entry_intended(chain.state))

    def test_a_healthy_intent_record_is_left_alone_by_settling(self):
        done = ['planned', 'authorized', 'applying', 'applied', 'verified']
        chain = FakeChain({'public-intent': [list(done)]})
        self.assertEqual(lifecycle.settle_open('env', {'chain': chain, 'chain_id': 'c1'}, object(), 'public-intent'), [])
        self.assertEqual(chain.state['stages']['public-intent'], [done])

    def test_a_half_written_intent_is_ignored(self):
        done = ['planned', 'authorized', 'applying', 'applied', 'verified']
        state = {'stages': {'public-intent': [done, ['planned', 'authorized', 'applying']]}}
        self.assertTrue(lifecycle.public_entry_intended(state))
        withdrawn = ['planned', 'authorized', 'applying', 'applied']
        state = {'stages': {'public-intent': [done, withdrawn, ['planned']]}}
        self.assertFalse(lifecycle.public_entry_intended(state))

    def test_the_newest_recorded_intent_wins_and_pause_changes_nothing(self):
        chain = FakeChain({'public-entry': [['planned', 'authorized', 'applying', 'applied', 'verified']]})
        lifecycle.record_public_intent(chain, 'published')
        self.assertTrue(lifecycle.public_entry_intended(chain.state))
        chain.state['stages']['pause'] = [['planned', 'authorized', 'applying', 'applied', 'verified']]   # a pause records no intent
        self.assertTrue(lifecycle.public_entry_intended(chain.state))
        lifecycle.record_public_intent(chain, 'withdrawn')
        self.assertFalse(lifecycle.public_entry_intended(chain.state))
        lifecycle.record_public_intent(chain, 'published')
        self.assertTrue(lifecycle.public_entry_intended(chain.state))
        self.assertEqual(len(chain.state['stages']['public-intent']), 3)

    def test_an_unknown_intent_is_refused(self):
        with self.assertRaises(ValueError):
            lifecycle.record_public_intent(FakeChain(), 'maybe')


if __name__ == '__main__':
    unittest.main()

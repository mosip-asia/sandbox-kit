import sys
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
import chain_cancel


class ChainCancelTests(unittest.TestCase):
    def setUp(self):
        self.chain = 'chain-123456'
        self.state = {'chain_id': self.chain, 'deployment_generation': 'gen-abcd', 'revision': 'a' * 40}
        self.ownership = {'chain_id': self.chain, 'deployment_generation': 'gen-abcd',
                          'revision': 'a' * 40, 'authorization_id': self.chain}
        self.authorization = {'id': self.chain, 'actor': 'operator', 'commit': 'a' * 40,
                              'environments': {'hackathon-small': {'profile': 'hackathon'}}}
        self.run = {'id': 123456, 'event': 'workflow_dispatch',
                    'path': '.github/workflows/sandbox-kit-unattended-chain.yml',
                    'head_sha': 'a' * 40, 'actor': {'login': 'operator'}, 'status': 'in_progress'}

    def test_validates_matching_live_run(self):
        self.assertEqual('123456', chain_cancel.validate_run(
            self.chain, 'hackathon-small', self.ownership, self.state, self.authorization, self.run))

    def test_refuses_released_owner_or_completed_run(self):
        with self.assertRaises(chain_cancel.CancelFailure):
            chain_cancel.validate_scope(self.chain, 'hackathon-small', dict(self.ownership, status='released'),
                                        self.state, self.authorization)
        with self.assertRaises(chain_cancel.CancelFailure):
            chain_cancel.validate_run(self.chain, 'hackathon-small', self.ownership, self.state,
                                      self.authorization, dict(self.run, status='completed'))

    def test_refuses_mismatched_commit(self):
        with self.assertRaises(chain_cancel.CancelFailure):
            chain_cancel.validate_run(self.chain, 'hackathon-small', self.ownership, self.state,
                                      self.authorization, dict(self.run, head_sha='b' * 40))

    def test_another_authorized_operator_may_cancel_a_run_still_bound_to_its_own_author(self):
        store = unittest.mock.Mock()
        store.read.return_value = (self.authorization, None, None)
        ownership_reader, state_reader = unittest.mock.Mock(), unittest.mock.Mock()
        ownership_reader.read.return_value = (self.ownership, None)
        state_reader.read.return_value = (self.state, None, None)
        config = {'github': {'repository': 'mosip-asia/sandbox-kit', 'branch': 'main'}, 'environments': {'hackathon-small': {}}}
        cancelled = []
        with patch.object(chain_cancel.ke, 'check', return_value=[]), patch.object(chain_cancel.orchestrator_actor, 'verify_actor') as verify, \
                patch.object(chain_cancel.chain_ownership, 'ChainOwnership', return_value=ownership_reader), \
                patch.object(chain_cancel.chain_state_store, 'ChainStateStore', return_value=state_reader):
            arguments = dict(actions={'repository': 'mosip-asia/sandbox-kit', 'ref': 'refs/heads/main'}, event={'sender': {'login': 'colleague'}},
                             config=config, store=store, run_canceller=cancelled.append)
            chain_cancel.cancel('hackathon-small', self.chain, run_reader=lambda run_id: self.run, **arguments)
            with self.assertRaises(chain_cancel.CancelFailure):
                chain_cancel.cancel('hackathon-small', self.chain, run_reader=lambda run_id: dict(self.run, actor={'login': 'colleague'}), **arguments)
        self.assertEqual((cancelled, verify.call_count), (['123456'], 2))

    def test_released_scope_does_not_need_run_lookup(self):
        calls = []
        store = unittest.mock.Mock()
        store.storage_protection_verifier = object()
        store.read.return_value = (self.authorization, None, None)
        ownership_reader = unittest.mock.Mock()
        ownership_reader.read.return_value = (dict(self.ownership, status='released'), None)
        state_reader = unittest.mock.Mock()
        state_reader.read.return_value = (self.state, None, None)
        config = {'github': {'repository': 'mosip-asia/sandbox-kit', 'branch': 'main'},
                  'environments': {'hackathon-small': {}}}
        with patch.object(chain_cancel.ke, 'check', return_value=[]), \
                patch.object(chain_cancel.orchestrator_actor, 'verify_actor'), \
                patch.object(chain_cancel.dispatch, 'authorization_store', return_value=store), \
                patch.object(chain_cancel.chain_ownership, 'ChainOwnership', return_value=ownership_reader), \
                patch.object(chain_cancel.chain_state_store, 'ChainStateStore', return_value=state_reader):
            with self.assertRaises(chain_cancel.CancelFailure) as error:
                chain_cancel.cancel(
                    'hackathon-small', self.chain,
                    actions={'repository': 'mosip-asia/sandbox-kit', 'ref': 'refs/heads/main'},
                    event={'sender': {'login': 'operator'}}, config=config, store=store,
                    run_reader=lambda run_id: calls.append(run_id))
        self.assertEqual('scope', error.exception.phase)
        self.assertEqual([], calls)


if __name__ == '__main__':
    unittest.main()

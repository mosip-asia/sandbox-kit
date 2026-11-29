import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
import chain_status


class ChainStatusTests(unittest.TestCase):
    def setUp(self):
        self.store = type('Store', (), {'client': object(), 'bucket': 'state-bucket',
                                        'account_id': '123456789012', 'kms_key_arn': 'arn:test',
                                        'storage_protection_verifier': lambda: True})()
        self.owner = {'chain_id': 'chain-123456', 'deployment_generation': 'gen-abcd',
                      'revision': 'a' * 40, 'authorization_id': 'chain-123456', 'status': 'released'}
        self.state = {'chain_id': 'chain-123456', 'deployment_generation': 'gen-abcd',
                      'revision': 'a' * 40, 'sequence': 2,
                      'stages': {'capacity': [['planned', 'authorized', 'applying']]}}

    def read(self):
        class Owner:
            def __init__(self, *_args, **_kwargs): pass
            def read(_self): return self.owner, 'owner-version'

        class State:
            def __init__(self, *_args, **_kwargs): pass
            def read(_self): return self.state, 'etag', 'state-version'

        owner_factory = lambda *_args, **_kwargs: Owner()
        state_factory = lambda *_args, **_kwargs: State()
        with patch.object(chain_status.ke, 'check', return_value=[]):
            config = {'environments': {'hackathon-small': {}}}
            return chain_status.read_status('hackathon-small', 'chain-123456', config=config, store=self.store,
                                            ownership_factory=owner_factory, state_factory=state_factory)

    def test_returns_only_safe_current_chain_state(self):
        self.owner, self.state = self.owner, self.state
        result = self.read()
        self.assertEqual('released', result['ownership'])
        self.assertEqual({'capacity': 'applying'}, result['stages'])
        self.assertEqual('state-version', result['state_version'])

    def test_refuses_owner_state_generation_mismatch(self):
        self.owner = dict(self.owner, deployment_generation='gen-other')
        with self.assertRaisesRegex(ValueError, 'do not match'):
            self.read()


if __name__ == '__main__':
    unittest.main()

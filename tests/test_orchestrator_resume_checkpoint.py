import unittest

from scripts.operations.orchestrator_resume_checkpoint import recover


class OrchestratorResumeCheckpointTests(unittest.TestCase):
    def test_recovers_exact_chain_bound_review_digests(self):
        rows = [
            {'chain_id': 'chain-123456', 'stage': 'capacity', 'attempt': 1,
             'review_sha256': 'a' * 64, 'review_issued_at': '2026-11-18T04:18:50Z'},
            {'chain_id': 'chain-123456', 'stage': 'mosip', 'attempt': 1,
             'review_sha256': 'b' * 64, 'bundle_sha256': 'c' * 64,
             'review_issued_at': '2026-11-18T04:20:00Z'},
        ]
        log = '\n'.join('runner output ' + __import__('json').dumps(row) for row in rows)
        self.assertEqual(recover('chain-123456', run_logs=log), {
            'chain_id': 'chain-123456', 'capacity_bundle_sha256': 'a' * 64,
            'mosip_attempt': 1, 'mosip_review_sha256': 'b' * 64,
            'mosip_bundle_sha256': 'c' * 64})

    def test_refuses_missing_or_invalid_digest_handoffs(self):
        with self.assertRaises(ValueError):
            recover('chain-123456', run_logs='{}')
        bad = '{"chain_id":"chain-123456","stage":"capacity","review_sha256":"bad"}\n'
        with self.assertRaises(ValueError):
            recover('chain-123456', run_logs=bad)


if __name__ == '__main__':
    unittest.main()

"""The browser journey receives a protected, single-use chain attempt."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import chain_journey_evidence as evidence


class Client:
    def __init__(self):
        self.puts = []

    def put_object(self, **kwargs):
        self.puts.append(kwargs)


class Store:
    bucket, account_id = 'bucket', '123456789012'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/k'
    storage_protection_verifier = staticmethod(lambda: True)

    def __init__(self):
        self.client = Client()


class Chain:
    transitions = []

    def __init__(self, *args, **kwargs):
        pass

    def read(self):
        return {'environment': 'hackathon-small', 'chain_id': 'chain-123456',
                'deployment_generation': 'gen-1', 'revision': 'a' * 40}, 'etag', 'version'

    def transition(self, etag, **kwargs):
        self.transitions.append(kwargs)


class JourneyEvidenceTests(unittest.TestCase):
    def setUp(self):
        Chain.transitions = []

    def test_intent_is_kms_bound_to_review_and_attempt_and_records_planned(self):
        store = Store()
        result = evidence.retain('hackathon-small', 'chain-123456', 'b' * 64,
                                 'esignet-journey', 1, store=store, state_factory=Chain)
        row, = store.client.puts
        self.assertEqual(row['Key'], result['evidence_prefix']+'journey-intent.json')
        self.assertEqual((row['ServerSideEncryption'], row['SSEKMSKeyId'], row['IfNoneMatch']),
                         ('aws:kms', store.kms_key_arn, '*'))
        body = json.loads(row['Body'])
        self.assertEqual((body['action'], body['review_sha256'], body['revision']),
                         ('journey', 'b'*64, 'a'*40))
        self.assertEqual((result['plan_sha256'], hashlib.sha256(row['Body']).hexdigest()),
                         (result['plan_sha256'], result['plan_sha256']))
        self.assertEqual(Chain.transitions[0]['status'], 'planned')

    def test_invalid_review_or_attempt_is_refused(self):
        store = Store()
        for review, attempt in (('short', 1), ('b'*64, 2)):
            with self.subTest(review=review, attempt=attempt), self.assertRaises(ValueError):
                evidence.retain('hackathon-small', 'chain-123456', review,
                                'esignet-journey', attempt, store=store, state_factory=Chain)
        self.assertEqual((store.client.puts, Chain.transitions), ([], []))


if __name__ == '__main__':
    unittest.main()

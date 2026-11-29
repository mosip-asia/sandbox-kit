"""Conditional claims are unit tested with an atomic fake, never a live AWS bucket."""
import copy
import datetime as dt
from pathlib import Path
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from chain_execution_record import ExecutionRecordError, MAX_ATTEMPT, S3ExecutionClaims, claim_key, validate

NOW = dt.datetime(2026, 11, 16, tzinfo=dt.timezone.utc)
KMS = 'arn:aws:kms:ap-south-1:123456789012:key/abc-123'


def record():
    return {'authorization_id': 'chain-1', 'environment': 'event', 'generation': 'generation-1',
            'stage': 'mosip', 'action': 'recover', 'attempt': 1, 'commit': 'a' * 40,
            'review_sha256': 'b' * 64, 'plan_sha256': 'c' * 64, 'expires_at': '2026-11-17T00:00:00Z'}


class FakeS3:
    def __init__(self):
        self.lock = threading.Lock()
        self.objects = {}
        self.versioning = 'Enabled'
        self.puts = []
        self.force_empty_listing = False

    def get_bucket_versioning(self, **kwargs):
        return {'Status': self.versioning}

    def list_object_versions(self, **kwargs):
        with self.lock:
            return {'Versions': [] if self.force_empty_listing else [{'Key': k} for k in self.objects], 'DeleteMarkers': []}

    def put_object(self, **kwargs):
        with self.lock:
            self.puts.append(kwargs)
            if kwargs['Key'] in self.objects:
                raise RuntimeError('precondition failed')
            self.objects[kwargs['Key']] = kwargs['Body']
            return {'VersionId': 'v1', 'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': KMS}


class ClaimsTests(unittest.TestCase):
    def setUp(self):
        self.s3 = FakeS3()
        self.store = S3ExecutionClaims(self.s3, 'private-bucket', '123456789012', KMS, 'claims/chain')
        self.record = record()

    def claim(self, value=None, **kwargs):
        value = self.record if value is None else value
        return self.store.claim(value, copy.deepcopy(value), lambda: NOW, storage_protection_verified=True, **kwargs)

    def test_claim_is_encrypted_conditional_and_replay_refused(self):
        result = self.claim()
        put = self.s3.puts[0]
        self.assertEqual((put['IfNoneMatch'], put['ServerSideEncryption'], put['SSEKMSKeyId']), ('*', 'aws:kms', KMS))
        self.assertEqual(result['version_id'], 'v1')
        with self.assertRaises(ExecutionRecordError):
            self.claim()
        changed = copy.deepcopy(self.record)
        changed['plan_sha256'] = 'd' * 64
        self.assertEqual(claim_key(changed), claim_key(self.record))
        with self.assertRaises(ExecutionRecordError):
            self.claim(changed)

    def test_concurrent_claims_one_winner(self):
        self.s3.force_empty_listing = True
        def run(_):
            try:
                self.claim()
                return True
            except Exception:
                return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(run, range(8))), 1)

    def test_fields_expiry_and_protection_fail_closed(self):
        for name in self.record:
            bad = copy.deepcopy(self.record)
            bad[name] = 99 if name == 'attempt' else 'different'
            with self.subTest(field=name), self.assertRaises(ExecutionRecordError):
                validate(bad, self.record, NOW)
        with self.assertRaises(ExecutionRecordError):
            validate(self.record, self.record, dt.datetime(2026, 11, 17, tzinfo=dt.timezone.utc))
        with self.assertRaises(ExecutionRecordError):
            self.store.claim(self.record, self.record, lambda: NOW, storage_protection_verified=False)
        self.s3.versioning = 'Suspended'
        with self.assertRaises(ExecutionRecordError):
            self.claim()
        self.assertFalse(self.s3.puts)

    def test_expired_during_history_read_never_writes(self):
        times = iter([NOW, dt.datetime(2026, 11, 17, tzinfo=dt.timezone.utc)])
        with self.assertRaises(ExecutionRecordError):
            self.store.claim(self.record, self.record, lambda: next(times), storage_protection_verified=True)
        self.assertFalse(self.s3.puts)

    def test_attempt_numbers_are_bounded_by_the_evidence_prefix_not_by_the_recovery_limit(self):
        """Found live (chain-45256486141): attempt 6 was a legitimate third recovery pass (three earlier attempts had never reached the apply) and the claim was refused as an
        invalid record because the attempt was capped at 5. The recovery limit is enforced from chain state by the gate; this number only has to be a valid attempt."""
        for attempt in (1, 2, 5, 6, 7, 15, 16, 100):
            value = dict(self.record, attempt=attempt)
            validate(value, copy.deepcopy(value), NOW)
        for attempt in (0, 101, -1, True, '6', 6.0):
            value = dict(self.record, attempt=attempt)
            with self.subTest(attempt=attempt), self.assertRaises(ExecutionRecordError):
                validate(value, copy.deepcopy(value), NOW)
        import chain_stage_interface
        self.assertEqual(MAX_ATTEMPT, 100)
        chain_stage_interface.evidence_prefix('e', 'chain-123456', 'mosip', 'plan', MAX_ATTEMPT)      # the same bound as the evidence prefix
        with self.assertRaises(ValueError):
            chain_stage_interface.evidence_prefix('e', 'chain-123456', 'mosip', 'plan', MAX_ATTEMPT + 1)

    def test_delete_marker_and_ambiguous_response_stop(self):
        self.s3.list_object_versions = lambda **kw: {'DeleteMarkers': [{'Key': kw['Prefix']}], 'Versions': []}
        with self.assertRaises(ExecutionRecordError):
            self.claim()
        self.assertFalse(self.s3.puts)
        self.s3.list_object_versions = lambda **kw: {'Versions': [], 'DeleteMarkers': []}
        self.s3.put_object = lambda **kw: {'VersionId': 'null'}
        with self.assertRaises(ExecutionRecordError):
            self.claim()


if __name__ == '__main__':
    unittest.main()

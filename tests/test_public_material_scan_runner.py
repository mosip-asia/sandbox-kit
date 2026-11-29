import sys
import unittest
from pathlib import Path
from io import BytesIO
import json
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
import public_material_scan_runner as runner


class PublicMaterialScanRunnerTests(unittest.TestCase):
    def test_run_ids_accept_commas_and_whitespace(self):
        self.assertEqual(['123456', '23456789'], runner.parse_run_ids('123456, 23456789'))

    def test_run_ids_reject_duplicates_and_malformed_values(self):
        for value in ('123456 123456', '12345', '123456;echo', ''):
            with self.subTest(value=value), self.assertRaises(ValueError):
                runner.parse_run_ids(value)

    def test_run_log_failure_does_not_expose_stderr(self):
        class Result:
            returncode = 1
            stdout = b''
            stderr = b'protected-secret-value'

        with self.assertRaises(ValueError) as error:
            runner.read_run_log('123456', 'owner/repo', run=lambda *args, **kwargs: Result())
        self.assertNotIn('protected-secret-value', str(error.exception))

    def test_scan_reports_only_source_label_and_encoding(self):
        with patch.object(runner, 'collect_protected_values', return_value={
                'generated.runner-inputs.password': 'safe-sentinel-value'}):
            result = runner.scan_chain('hackathon-small', 'chain-123456', '123456', 'owner/repo', {},
                                       config={}, store=object(),
                                       log_reader=lambda *_: 'log contains safe-sentinel-value',
                                       review_reader=lambda *_: {})
        self.assertFalse(result['passed'])
        self.assertGreaterEqual(result['finding_count'], 1)
        self.assertIn({'source': 'run-123456.log', 'label': 'generated.runner-inputs.password',
                       'encoding': 'raw'}, result['findings'])
        self.assertNotIn('safe-sentinel-value', repr(result))

    def test_scan_failure_keeps_only_fixed_phase_and_safe_error_code(self):
        error = RuntimeError('sensitive details must not escape')
        error.code = 'AccessDenied'
        with patch.object(runner, 'collect_protected_values', side_effect=error):
            with self.assertRaises(runner.ScanFailure) as caught:
                runner.scan_chain('hackathon-small', 'chain-123456', '123456', 'owner/repo', {},
                                  config={}, store=object())
        self.assertEqual('protected-values', caught.exception.phase)
        self.assertEqual('AccessDenied', caught.exception.code)
        self.assertNotIn('sensitive details', str(caught.exception))

    def test_scan_failure_extracts_safe_aws_error_code(self):
        class ClientError(Exception):
            response = {'Error': {'Code': 'NoSuchKey', 'Message': 'private key material'}}

        failure = runner.ScanFailure('protected-review-storage', ClientError())
        self.assertEqual('NoSuchKey', failure.code)
        self.assertNotIn('private key material', str(failure))

    def test_short_secret_is_reported_as_unscanned(self):
        with patch.object(runner, 'collect_protected_values', return_value={}):
            result = runner.scan_chain('hackathon-small', 'chain-123456', '123456', 'owner/repo',
                                       {'SHORT_TOKEN': 'abc'}, config={}, store=object(),
                                       log_reader=lambda *_: 'clean', review_reader=lambda *_: {})
        self.assertFalse(result['passed'])
        self.assertEqual(['repository.SHORT_TOKEN'], result['unscanned_labels'])

    def test_capacity_review_digest_selects_only_its_public_review_files(self):
        class Client:
            def get_object(self, **kwargs):
                return {'Body': BytesIO(kwargs['Key'].encode())}

        class Store:
            account_id = '123456789012'
            client = Client()

        digest = 'a' * 64
        issued = '2026-11-18T00:00:00Z'
        sources = runner.read_capacity_reviews(
            'hackathon-small', 'chain-123456', {'run-123456.log':
             'time {"chain_id":"chain-123456","stage":"capacity","review_sha256":"' + digest +
             '","review_issued_at":"' + issued + '"}'},
            {'aws': {'state_bucket': 'state-bucket'}}, Store())
        self.assertEqual({'capacity-review-' + digest + '/stage.json',
                          'capacity-review-' + digest + '/machines.tfvars.json'}, set(sources))
        self.assertIn(digest, sources['capacity-review-' + digest + '/stage.json'])

    def test_protected_cluster_reviews_and_plans_are_encrypted_and_bounded(self):
        record = {'chain_id': 'chain-123456', 'stage': 'platform', 'attempt': 1,
                  'review_sha256': 'a' * 64, 'bundle_sha256': 'b' * 64,
                  'review_issued_at': '2026-11-18T00:00:00Z'}

        class Client:
            def head_object(self, **kwargs):
                self.asserted_key = kwargs['Key']
                return {'ContentLength': 10, 'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': 'key-arn'}

        class Store:
            bucket = 'state-bucket'
            account_id = '123456789012'
            kms_key_arn = 'key-arn'
            client = Client()

        result = runner.audit_cluster_review_storage('hackathon-small', 'chain-123456',
                                                     {'run-123456.log': json.dumps(record)}, Store())
        self.assertEqual(6, result['object_count'])
        self.assertEqual(60, result['total_bytes'])
        self.assertEqual(1024 * 1024 * 1024, result['max_object_bytes'])

    def test_protected_cluster_storage_rejects_unencrypted_objects(self):
        record = {'chain_id': 'chain-123456', 'stage': 'mosip', 'attempt': 1,
                  'review_sha256': 'a' * 64, 'bundle_sha256': 'b' * 64,
                  'review_issued_at': '2026-11-18T00:00:00Z'}

        class Client:
            def head_object(self, **kwargs):
                return {'ContentLength': 10, 'ServerSideEncryption': 'AES256'}

        class Store:
            bucket = 'state-bucket'
            account_id = '123456789012'
            kms_key_arn = 'key-arn'
            client = Client()

        with self.assertRaises(runner.StorageAuditFailure) as caught:
            runner.audit_cluster_review_storage('hackathon-small', 'chain-123456',
                                                {'run-123456.log': json.dumps(record)}, Store())
        self.assertEqual('object-encryption', caught.exception.code)


if __name__ == '__main__':
    unittest.main()

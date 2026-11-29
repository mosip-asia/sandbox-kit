"""Focused tests for the AWS CLI adapter used by chain stores."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from chain_store_aws_cli import ChainStoreAwsCli


OWNER = '123456789012'
BUCKET = 'fixture-bucket'
KEY = 'environments/sandboxkit/authorizations/chain-01.json'
KMS = 'arn:aws:kms:ap-south-1:' + OWNER + ':key/test-key'


class FakeRunner:
    def __init__(self):
        self.calls = []
        self.payload = b'{"hello":"chain"}'

    def __call__(self, command, **kwargs):
        self.calls.append((command, kwargs))
        operation = command[command.index('s3api') + 1]
        if operation == 'get-bucket-versioning':
            output = {'Status': 'Enabled'}
        elif operation == 'list-object-versions':
            output = {'Versions': [], 'DeleteMarkers': [], 'IsTruncated': False}
        elif operation == 'put-object':
            body_arg = command[command.index('--body') + 1]
            if '://' in body_arg:
                raise AssertionError('streaming body must be a plain file path')
            body_path = Path(body_arg)
            self.assert_private(body_path)
            if body_path.read_bytes() != self.payload:
                raise AssertionError('put body differs')
            output = {'VersionId': 'version-1', 'ETag': '"etag"'}
        elif operation == 'get-object':
            destination = Path(command[-3])  # key, destination, then global output flags
            destination.write_bytes(self.payload)
            output = {'VersionId': 'version-1', 'ETag': '"etag"',
                      'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': KMS}
        elif operation == 'head-object':
            output = {'VersionId': 'version-1', 'ContentLength': 17,
                      'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': KMS}
        elif operation in ('get-bucket-acl', 'get-bucket-location', 'get-bucket-encryption',
                           'get-public-access-block', 'get-bucket-policy'):
            output = {}
        else:
            raise AssertionError(operation)
        return subprocess.CompletedProcess(command, 0, json.dumps(output).encode(), b'sensitive diagnostics')

    @staticmethod
    def assert_private(path):
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise AssertionError('temporary body file is not private')


class ChainStoreAwsCliTests(unittest.TestCase):
    def setUp(self):
        self.runner = FakeRunner()
        self.client = ChainStoreAwsCli('ap-south-1', run=self.runner)

    def common(self):
        return {'Bucket': BUCKET, 'ExpectedBucketOwner': OWNER}

    def test_versioning_and_paginated_history_arguments(self):
        self.assertEqual(self.client.get_bucket_versioning(**self.common()), {'Status': 'Enabled'})
        result = self.client.list_object_versions(**self.common(), Prefix=KEY,
                                                  KeyMarker=KEY, VersionIdMarker='ver-1')
        self.assertEqual(result['IsTruncated'], False)
        command = self.runner.calls[-1][0]
        self.assertIn('--expected-bucket-owner', command)
        self.assertIn(OWNER, command)
        self.assertIn('--version-id-marker', command)
        self.assertIn('--no-paginate', command)
        self.assertNotIn('--max-attempts', command)
        self.assertNotIn('sensitive diagnostics', repr(self.runner.calls))

    def test_protected_store_metadata_reads_are_bucket_owner_bound(self):
        for method in ('get_bucket_acl', 'get_bucket_location', 'get_bucket_encryption',
                       'get_public_access_block', 'get_bucket_policy'):
            with self.subTest(method=method):
                getattr(self.client, method)(**self.common())
                command = self.runner.calls[-1][0]
                self.assertIn('--expected-bucket-owner', command)
                self.assertIn(OWNER, command)

    def test_a_timeout_is_reported_as_a_fixed_code_and_a_long_timeout_can_be_chosen(self):
        import subprocess
        def slow(command, **kwargs):
            raise subprocess.TimeoutExpired(command, kwargs['timeout'])
        client = ChainStoreAwsCli('ap-south-1', run=slow, timeout=1800)
        with self.assertRaises(RuntimeError) as caught:
            client.get_bucket_versioning(**self.common())
        self.assertEqual(caught.exception.code, 'Timeout')
        self.assertEqual(client.timeout, 1800)

    def test_put_accepts_only_the_two_reviewed_content_types(self):
        for content_type, accepted in (('application/octet-stream', True), ('text/html', False)):
            with self.subTest(content_type=content_type):
                call = lambda: self.client.put_object(
                    **self.common(), Key=KEY, Body=self.runner.payload, ContentType=content_type,
                    IfNoneMatch='*', ServerSideEncryption='aws:kms', SSEKMSKeyId=KMS)
                if accepted:
                    call()
                    self.assertIn(content_type, self.runner.calls[-1][0])
                else:
                    with self.assertRaises(ValueError):
                        call()

    def test_put_can_overwrite_only_against_an_exact_etag_and_never_with_both_conditions(self):
        base = dict(**self.common(), Key=KEY, Body=self.runner.payload, ContentType='application/json',
                    ServerSideEncryption='aws:kms', SSEKMSKeyId=KMS)
        self.client.put_object(**base, IfMatch='"etag-1"')
        command = self.runner.calls[-1][0]
        self.assertIn('--if-match', command)
        self.assertIn('"etag-1"', command)
        self.assertNotIn('--if-none-match', command)
        with self.assertRaises(ValueError):
            self.client.put_object(**base, IfMatch='"etag-1"', IfNoneMatch='*')
        with self.assertRaises(ValueError):
            self.client.put_object(**base, IfMatch='')

    def test_conditional_kms_put_and_streaming_versioned_get(self):
        put = self.client.put_object(**self.common(), Key=KEY, Body=self.runner.payload,
                                     ContentType='application/json', IfNoneMatch='*',
                                     ServerSideEncryption='aws:kms', SSEKMSKeyId=KMS)
        self.assertEqual(put['VersionId'], 'version-1')
        command = self.runner.calls[-1][0]
        for expected in ('--if-none-match', '*', '--server-side-encryption', 'aws:kms',
                         '--ssekms-key-id', KMS):
            self.assertIn(expected, command)
        response = self.client.get_object(**self.common(), Key=KEY, VersionId='version-1')
        body = response['Body']
        self.assertEqual(body.read(), self.runner.payload)
        self.assertEqual(response['VersionId'], 'version-1')
        self.assertEqual(response['SSEKMSKeyId'], KMS)
        body.close()
        self.assertTrue(body._stream.closed)
        self.assertIn('--version-id', self.runner.calls[-1][0])

    def test_head_object_reads_metadata_without_body_and_binds_version(self):
        response = self.client.head_object(**self.common(), Key=KEY, VersionId='version-1')
        self.assertEqual(response['ContentLength'], 17)
        self.assertEqual(response['ServerSideEncryption'], 'aws:kms')
        command = self.runner.calls[-1][0]
        self.assertIn('head-object', command)
        self.assertIn('--expected-bucket-owner', command)
        self.assertIn('--version-id', command)
        self.assertNotIn('--body', command)

    def test_rejects_bad_owner_and_malformed_or_duplicate_json(self):
        with self.assertRaises(ValueError):
            self.client.get_bucket_versioning(Bucket=BUCKET, ExpectedBucketOwner='wrong')

        class InvalidRunner:
            def __call__(self, command, **kwargs):
                return subprocess.CompletedProcess(command, 0, b'{"Status":"Enabled","Status":"Suspended"}', b'')

        client = ChainStoreAwsCli('ap-south-1', run=InvalidRunner())
        with self.assertRaisesRegex(ValueError, 'Malformed'):
            client.get_bucket_versioning(**self.common())

    def test_cli_failure_is_generic_and_does_not_retry(self):
        class FailedRunner:
            calls = 0

            def __call__(self, command, **kwargs):
                self.calls += 1
                return subprocess.CompletedProcess(command, 1, b'secret', b'secret')

        runner = FailedRunner()
        client = ChainStoreAwsCli('ap-south-1', run=runner)
        with self.assertRaisesRegex(RuntimeError, 'AWS S3 operation failed') as error:
            client.get_bucket_versioning(**self.common())
        self.assertNotIn('secret', str(error.exception))
        self.assertEqual(runner.calls, 1)


if __name__ == '__main__':
    unittest.main()

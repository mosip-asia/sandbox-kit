"""A conditional-write conflict must be recognised through the REAL store adapter (ChainStoreAwsCli), not only through boto's ClientError.

Every protected-store write is conditional (create-once, or compare-and-swap) and treats `PreconditionFailed` as a normal conflict. The stores read that code from boto's
`exc.response['Error']['Code']`; the AWS CLI adapter the chains use exposes it as `exc.code` and has no `.response`, so through it a lost race surfaced as a raw
RuntimeError instead of the store's own conflict error (and the secret store did not read the value another writer had created). The unit tests of the stores used boto-shaped
fakes, which hid this. Here the adapter is real; only the `aws` process it launches is controlled (exit status and stderr as the CLI prints them).

REAL: ChainStoreAwsCli, the stores. SIMULATED: the `aws` process answers (no network)."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'tests'))

import chain_authorization_store
import chain_ownership
import chain_secret_store
import chain_state_store
import chain_store_aws_cli
import tls_store
from test_chain_authorization_store import fixture as authorization_fixture, NOW
from test_tls_store import make_pair, DOMAIN

ACCOUNT = '123456789012'
KMS = 'arn:aws:kms:ap-south-1:' + ACCOUNT + ':key/11111111-1111-1111-1111-111111111111'
BUCKET = 'sandbox-kit-test-bucket'


def aws(put_error=None):
    """A controlled `aws` process: an empty versioned bucket whose put-object fails with the given CLI error (or succeeds)."""
    calls = []

    def run(command, input=None, capture_output=True, check=False, timeout=None):
        operation = command[command.index('s3api') + 1]
        calls.append(operation)
        if operation == 'get-bucket-versioning':
            return subprocess.CompletedProcess(command, 0, b'{"Status": "Enabled"}', b'')
        if operation == 'list-object-versions':
            return subprocess.CompletedProcess(command, 0, b'{"IsTruncated": false}', b'')
        if operation == 'put-object':
            if put_error:
                message = 'An error occurred (%s) when calling the PutObject operation: %s' % put_error
                return subprocess.CompletedProcess(command, 254, b'', message.encode())
            return subprocess.CompletedProcess(command, 0, json.dumps({'VersionId': 'v1', 'ETag': '"e"'}).encode(), b'')
        return subprocess.CompletedProcess(command, 254, b'', b'An error occurred (NoSuchKey) when calling the GetObject operation: missing')
    return chain_store_aws_cli.ChainStoreAwsCli('ap-south-1', run=run), calls


LOST_RACE = ('PreconditionFailed', 'At least one of the pre-conditions you specified did not hold')


class ErrorCode(unittest.TestCase):
    def test_reads_the_adapter_code_and_the_boto_form_and_nothing_else(self):
        adapter = RuntimeError(); adapter.code = 'PreconditionFailed'
        boto = Exception(); boto.response = {'Error': {'Code': '412'}}
        self.assertEqual(chain_store_aws_cli.error_code(adapter), 'PreconditionFailed')
        self.assertEqual(chain_store_aws_cli.error_code(boto), '412')
        for other in (Exception(), ValueError('x'), type('E', (Exception,), {'code': 412})(), type('E', (Exception,), {'response': {'Error': 'no'}})()):
            self.assertIsNone(chain_store_aws_cli.error_code(other))

    def test_the_real_adapter_error_carries_only_the_bare_code(self):
        client, _ = aws(LOST_RACE)
        with self.assertRaises(RuntimeError) as caught:
            client.put_object(Bucket=BUCKET, ExpectedBucketOwner=ACCOUNT, Key='k', Body=b'x', IfNoneMatch='*', ContentType='application/json',
                              ServerSideEncryption='aws:kms', SSEKMSKeyId=KMS)
        self.assertEqual(chain_store_aws_cli.error_code(caught.exception), 'PreconditionFailed')
        self.assertFalse(hasattr(caught.exception, 'response'))
        self.assertNotIn('pre-conditions', str(caught.exception))


class LostRaceThroughTheRealAdapter(unittest.TestCase):
    def test_chain_state_create_reports_a_conflict(self):
        client, _ = aws(LOST_RACE)
        store = chain_state_store.ChainStateStore(client, BUCKET, ACCOUNT, KMS, 'sandboxkit', 'chain-1', storage_protection_verifier=lambda: True)
        with self.assertRaises(chain_state_store.ConflictError):
            store.create(chain_id='chain-1', deployment_generation='generation-1', revision='a' * 40)

    def test_ownership_acquire_reports_a_conflict(self):
        client, _ = aws(LOST_RACE)
        guard = chain_ownership.ChainOwnership(client, BUCKET, ACCOUNT, KMS, 'sandboxkit', storage_protection_verifier=lambda: True)
        with self.assertRaises(chain_ownership.OwnershipConflict):
            guard.acquire(chain_id='chain-1', deployment_generation='generation-1', revision='a' * 40, authorization_id='chain-1')

    def test_authorization_create_reports_a_conflict(self):
        client, _ = aws(LOST_RACE)
        authorization, context = authorization_fixture()
        store = chain_authorization_store.ChainAuthorizationStore(client, BUCKET, ACCOUNT, KMS, 'sandboxkit', storage_protection_verifier=lambda: True)
        with self.assertRaises(chain_authorization_store.AuthorizationConflict):
            store.create(authorization, context, NOW)

    def test_tls_store_reports_that_the_pair_exists(self):
        client, _ = aws(LOST_RACE)
        cert, key = make_pair()
        with self.assertRaises(tls_store.TlsRefused) as caught:
            tls_store.store(client, BUCKET, ACCOUNT, KMS, 'sandboxkit', DOMAIN, 'main', cert, key)
        self.assertEqual(str(caught.exception.code), 'Exists')

    def test_secret_store_falls_through_to_read_the_value_that_won(self):
        client, calls = aws(LOST_RACE)
        store = chain_secret_store.ChainSecretStore(client, BUCKET, ACCOUNT, KMS, 'sandboxkit', 'generation-1', storage_protection_verifier=lambda: True)
        with self.assertRaises(Exception) as caught:
            store.create_or_read('name', b'value')
        # The conflict was recognised: the store went on to look for the other writer's value (a listing after the failed put) instead of re-raising the adapter error.
        self.assertGreater(calls.count('list-object-versions'), 1)
        self.assertNotIsInstance(caught.exception, RuntimeError)

    def test_a_different_adapter_error_is_still_not_treated_as_a_conflict(self):
        client, _ = aws(('AccessDenied', 'denied'))
        store = chain_state_store.ChainStateStore(client, BUCKET, ACCOUNT, KMS, 'sandboxkit', 'chain-1', storage_protection_verifier=lambda: True)
        with self.assertRaises(RuntimeError):
            store.create(chain_id='chain-1', deployment_generation='generation-1', revision='a' * 40)


if __name__ == '__main__':
    unittest.main()

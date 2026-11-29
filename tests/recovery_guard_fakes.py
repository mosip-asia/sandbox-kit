"""The in-memory protected store shared by test_orchestrator_recovery_guard and the processes its checkpoint steps start (see recovery_guard_shim)."""
from test_chain_state_store import FakeS3, S3Error

BUCKET, ACCOUNT = 'fixture-bucket', '123456789012'
KMS = 'arn:aws:kms:ap-south-1:123456789012:key/test-key'


class VersionedS3(FakeS3):
    """FakeS3 plus the encryption receipts the write-once records check, prefix listings, head and delete, and one key fragment whose listing can be made to fail."""
    unlistable = None

    def list_object_versions(self, **kwargs):
        """Every version under the prefix, as S3 lists it (the callers filter by exact key)."""
        prefix = kwargs['Prefix']
        if self.unlistable and self.unlistable in prefix:
            raise S3Error('AccessDenied')
        rows = [{'Key': key, 'VersionId': item['VersionId'], 'IsLatest': item is self.objects.get(key)}
                for key, history in self.histories.items() if key.startswith(prefix) and self.objects.get(key) is not None for item in reversed(history)]
        return {'Versions': rows, 'DeleteMarkers': [], 'IsTruncated': False}

    def head_object(self, **kwargs):
        if self.objects.get(kwargs['Key']) is None:
            raise S3Error('404')
        return {'ETag': self.objects[kwargs['Key']]['ETag']}

    def delete(self, key, etag):
        if self.objects[key]['ETag'] != etag:
            raise S3Error('PreconditionFailed')
        del self.objects[key]

    def put_object(self, **kwargs):
        return {**super().put_object(**kwargs), 'ServerSideEncryption': kwargs['ServerSideEncryption'], 'SSEKMSKeyId': kwargs['SSEKMSKeyId']}


def verified():
    return True


class Store:
    bucket, account_id, kms_key_arn = BUCKET, ACCOUNT, KMS
    storage_protection_verifier = staticmethod(verified)

    def __init__(self, client, environment, records):
        self.client, self.environment, self.records = client, environment, records

    def read(self, authorization_id):
        return self.records[authorization_id], 'version', 'digest'

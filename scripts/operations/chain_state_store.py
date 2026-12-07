"""Conditional, versioned chain-state storage; not an authorization or guard.

Callers must reconcile evidence, Terraform state, and ownership before using
this primitive to resume. No operation here releases an ownership guard.

A trusted, independently implemented verifier is required on every operation.
It must establish effective IAM and bucket protections against object deletion,
version deletion, rollback, unconditional overwrite and versioning suspension
for all relevant principals. A callback returning True is only an attestation,
not proof of those protections. Policy checks and the history-list-to-put window
are not atomic, so protections must remain enforced throughout. No read or state
transition authorizes an execution or a retry; reconciliation and authorization
are separate caller responsibilities.
"""
import concurrent.futures
import copy
import json
import re
import chain_store_aws_cli


def _valid_history_version(row):
    return isinstance(row.get("VersionId"), str) and row["VersionId"] not in ("", "null") and type(row.get("IsLatest")) is bool


class ConflictError(ValueError):
    """The caller's view is stale or another writer won the conditional put."""


TRANSITIONS = {
    'planned': {'authorized', 'failed', 'expired'},
    'authorized': {'applying', 'failed', 'expired'},
    'applying': {'applied', 'failed'},
    'applied': {'verified', 'failed'},
    'verified': set(), 'failed': set(), 'expired': set(),
}
# Stages a deployment goes through again and again. A new attempt may follow a successful one; every other stage is done once and retried only after a failure.
REPEATABLE = frozenset({'pause', 'resume', 'vpn-journey', 'public-entry', 'public-intent'})
TOKEN = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}\Z')
REVISION = re.compile(r'[0-9a-f]{40}\Z')
KEY_ARN = re.compile(r'arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[a-zA-Z0-9-]+\Z')
MAX_BYTES = 64 * 1024 * 1024
PREFETCH_WORKERS = 8


def ended(stage):
    """The statuses of the newest attempt that allow another attempt of the stage."""
    return ('failed', 'expired') + (('applied', 'verified') if stage in REPEATABLE else ())


def _token(value):
    return isinstance(value, str) and TOKEN.fullmatch(value) is not None


def _validate(state, environment):
    if not isinstance(state, dict) or set(state) != {'schema', 'environment', 'chain_id', 'deployment_generation', 'revision', 'sequence', 'stages'}:
        raise ValueError('Invalid chain state fields')
    if type(state['schema']) is not int or state['schema'] != 1 or state['environment'] != environment:
        raise ValueError('Invalid chain state schema or environment')
    if not _token(state['chain_id']) or not _token(state['deployment_generation']) or not isinstance(state['revision'], str) or not REVISION.fullmatch(state['revision']):
        raise ValueError('Invalid immutable chain identity')
    if type(state['sequence']) is not int or state['sequence'] < 0 or not isinstance(state['stages'], dict):
        raise ValueError('Invalid chain sequence or stages')
    total = 0
    for stage, attempts in state['stages'].items():
        if not _token(stage) or not isinstance(attempts, list) or not attempts:
            raise ValueError('Invalid stage attempts')
        for index, history in enumerate(attempts):
            if not isinstance(history, list) or not history or history[0] != 'planned':
                raise ValueError('Attempt must start planned')
            if any(not isinstance(status, str) or status not in TRANSITIONS for status in history):
                raise ValueError('Invalid stage status')
            if any(after not in TRANSITIONS[before] for before, after in zip(history, history[1:])):
                raise ValueError('Invalid recorded stage transition')
            if index < len(attempts) - 1 and history[-1] not in ended(stage):
                raise ValueError('Retry requires a failed or expired prior attempt')
            total += len(history)
    if total != state['sequence']:
        raise ValueError('Sequence must match recorded transitions')


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate state field')
        result[key] = value
    return result


class ChainStateStore:
    def __init__(self, client, bucket, account_id, kms_key_arn, environment, chain_id, *, storage_protection_verifier=None):
        if not isinstance(bucket, str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', bucket):
            raise ValueError('Invalid bucket')
        if not isinstance(account_id, str) or not re.fullmatch(r'[0-9]{12}', account_id):
            raise ValueError('Invalid expected bucket owner')
        if not isinstance(kms_key_arn, str) or not KEY_ARN.fullmatch(kms_key_arn) or kms_key_arn.split(':')[4] != account_id:
            raise ValueError('An exact same-account KMS key ARN is required')
        if not _token(environment) or environment == 'shared' or not _token(chain_id):
            raise ValueError('An ordinary environment and chain ID are required')
        if not callable(storage_protection_verifier):
            raise ValueError('Independently verified storage protections required')
        self.storage_protection_verifier = storage_protection_verifier
        self.client, self.bucket, self.account_id = client, bucket, account_id
        self.kms_key_arn, self.environment, self.chain_id = kms_key_arn, environment, chain_id
        self.key = 'environments/' + environment + '/chains/' + chain_id + '/chain-state.json'
        self._verified_versions = {}     # version id -> (state, etag, version id), filled only by fetches that passed every per-version check

    def _args(self):
        return {'Bucket': self.bucket, 'ExpectedBucketOwner': self.account_id}

    def _history(self, key):
        # The trusted verifier must prevent deletion, rollback, unconditional
        # overwrite, and versioning suspension during this list/put window.
        args = {**self._args(), 'Prefix': key}
        result = []
        markers = set()
        while True:
            page = self.client.list_object_versions(**args)
            for kind in ('Versions', 'DeleteMarkers'):
                rows = page.get(kind, [])
                if not isinstance(rows, list):
                    raise ValueError('Invalid storage history response')
                for row in rows:
                    if not isinstance(row, dict) or not isinstance(row.get('Key'), str):
                        raise ValueError('Invalid storage history entry')
                    if row['Key'] == key:
                        if not _valid_history_version(row):
                            raise ValueError('Invalid storage history version')
                        result.append((kind, row['VersionId'], row['IsLatest']))
            truncated = page.get('IsTruncated', False)
            if type(truncated) is not bool:
                raise ValueError('Invalid history pagination')
            if not truncated:
                return result
            key_marker, version_marker = page.get('NextKeyMarker'), page.get('NextVersionIdMarker')
            if not isinstance(key_marker, str) or not isinstance(version_marker, str) or not key_marker or not version_marker or (key_marker, version_marker) in markers:
                raise ValueError('Invalid history pagination')
            markers.add((key_marker, version_marker))
            args.update(KeyMarker=key_marker, VersionIdMarker=version_marker)

    def _versioning(self):
        # This invokes a trusted independent verifier. A boolean or callback
        # alone does not establish that IAM and bucket controls are effective.
        if self.storage_protection_verifier() is not True:
            raise ValueError('Storage protection verification failed')
        if self.client.get_bucket_versioning(**self._args()).get('Status') != 'Enabled':
            raise ValueError('Chain state requires enabled bucket versioning')

    def _put(self, state, condition):
        _validate(state, self.environment)
        body = json.dumps(state, sort_keys=True, separators=(',', ':')).encode()
        if len(body) > MAX_BYTES:
            raise ValueError('Chain state exceeds size limit')
        try:
            response = self.client.put_object(**self._args(), Key=self.key, Body=body,
                ContentType='application/json', ServerSideEncryption='aws:kms', SSEKMSKeyId=self.kms_key_arn, **condition)
        except Exception as exc:
            code = chain_store_aws_cli.error_code(exc)
            if code in {'PreconditionFailed', 'ConditionalRequestConflict', '412', '409'}:
                raise ConflictError('Chain state conditional write conflicted') from exc
            raise
        if not isinstance(response.get('VersionId'), str) or response['VersionId'] in ('', 'null') or not response.get('ETag'):
            raise ValueError('S3 did not return a versioned state receipt; reconcile before retrying')
        return response['ETag'], response['VersionId']

    def create(self, chain_id, deployment_generation, revision):
        if chain_id != self.chain_id:
            raise ValueError('Chain ID differs from storage key')
        self._versioning()
        state = {'schema': 1, 'environment': self.environment, 'chain_id': chain_id,
                 'deployment_generation': deployment_generation, 'revision': revision, 'sequence': 0, 'stages': {}}
        if self._history(self.key):
            raise ConflictError('Existing state history prevents creation')
        return self._put(state, {'IfNoneMatch': '*'})

    def _read_version(self, version_id=None):
        args = {**self._args(), 'Key': self.key}
        if version_id is not None:
            args['VersionId'] = version_id
        response = self.client.get_object(**args)
        stream = response.get('Body')
        try:
            if response.get('ServerSideEncryption') != 'aws:kms' or response.get('SSEKMSKeyId') != self.kms_key_arn:
                raise ValueError('Stored chain state encryption differs')
            actual_version = response.get('VersionId')
            if (not isinstance(actual_version, str) or actual_version in ('', 'null') or
                    (version_id is not None and actual_version != version_id) or not response.get('ETag')):
                raise ValueError('Stored chain state must have a matching version and ETag')
            raw = stream.read(MAX_BYTES + 1)
            if not isinstance(raw, bytes) or not raw or len(raw) > MAX_BYTES:
                raise ValueError('Stored chain state is empty or too large')
            state = json.loads(raw, object_pairs_hook=_unique_pairs)
            _validate(state, self.environment)
            if state['chain_id'] != self.chain_id:
                raise ValueError('Chain ID differs from storage key')
            return state, response['ETag'], actual_version
        finally:
            if stream is not None and hasattr(stream, 'close'):
                stream.close()

    def _historic_version(self, version_id):
        """A listed past version. A version ID names immutable content, so one that already passed every per-version check in this store instance is not fetched again;
        the whole history is still walked and compared on every `read`. A copy is returned so a caller's edits never reach the cache."""
        if version_id not in self._verified_versions:
            self._verified_versions[version_id] = self._read_version(version_id)
        state, etag, actual = self._verified_versions[version_id]
        return copy.deepcopy(state), etag, actual

    def _prefetch(self, versions):
        """Fetch the versions not yet verified, concurrently, only when the client says its reads may overlap. A failed prefetch is ignored: the ordered walk in `read`
        fetches that version again and fails (or not) exactly as it did before."""
        missing = [v for v in versions if v not in self._verified_versions]
        if len(missing) < 2 or not getattr(self.client, 'concurrent_reads', False):
            return
        def fetch(version):
            try:
                return version, self._read_version(version)
            except Exception:
                return version, None
        with concurrent.futures.ThreadPoolExecutor(max_workers=PREFETCH_WORKERS) as pool:
            for version, result in pool.map(fetch, missing):
                if result is not None:
                    self._verified_versions[version] = result

    def read_if_present(self):
        """The current state, or None when the chain never had one (no history at all; a read error is never read as absence)."""
        self._versioning()
        return self.read()[0] if self._history(self.key) else None

    def read(self):
        self._versioning()
        current = self._read_version()
        history = self._history(self.key)  # S3 returns versions newest first.
        versions = [version for kind, version, _ in history if kind == 'Versions']
        if (not history or len(versions) != len(history) or len(set(versions)) != len(versions) or
                history[0][2] is not True or any(row[2] for row in history[1:]) or
                versions[0] != current[2]):
            raise ValueError('Chain state version history is ambiguous or changed')
        self._prefetch(versions)
        previous = None
        for version in reversed(versions):
            state = self._historic_version(version)[0]
            if previous is None:
                if state['sequence'] != 0:
                    raise ValueError('Chain history does not start at sequence zero')
            else:
                if (any(state[field] != previous[field] for field in
                        ('environment', 'chain_id', 'deployment_generation', 'revision')) or
                        state['sequence'] != previous['sequence'] + 1):
                    raise ValueError('Chain history identity or sequence differs')
                # Exactly one transition may be appended; existing history cannot change.
                changes = 0
                for stage in set(previous['stages']) | set(state['stages']):
                    before = previous['stages'].get(stage, [])
                    after = state['stages'].get(stage, [])
                    if before == after:
                        continue
                    if (len(after) == len(before) + 1 and after[:-1] == before and after[-1] == ['planned'] or
                            before and len(after) == len(before) and after[:-1] == before[:-1] and
                            after[-1][:-1] == before[-1] and len(after[-1]) == len(before[-1]) + 1):
                        changes += 1
                    else:
                        raise ValueError('Chain history was rewritten')
                if changes != 1:
                    raise ValueError('Chain history must append one transition')
            previous = state
        if previous != current[0]:
            raise ValueError('Current chain state differs from listed version')
        return current

    def transition(self, expected_etag, *, chain_id, deployment_generation, revision, stage, attempt, status):
        if not isinstance(expected_etag, str) or not expected_etag:
            raise ValueError('Expected ETag required')
        if not _token(stage) or type(attempt) is not int or attempt < 1 or not isinstance(status, str) or status not in TRANSITIONS:
            raise ValueError('Invalid stage transition request')
        state, etag, _ = self.read()
        if etag != expected_etag:
            raise ConflictError('Chain state has changed')
        if (chain_id, deployment_generation, revision) != (state['chain_id'], state['deployment_generation'], state['revision']):
            raise ValueError('Immutable chain identity differs')
        attempts = state['stages'].setdefault(stage, [])
        if attempt == len(attempts) + 1:
            if status != 'planned' or (attempts and attempts[-1][-1] not in ended(stage)):
                raise ValueError('New attempt requires planned status and a terminal failed or expired prior attempt')
            attempts.append([status])
        elif attempt == len(attempts) and status in TRANSITIONS[attempts[-1][-1]]:
            attempts[-1].append(status)
        else:
            raise ValueError('Illegal, duplicate or out-of-order transition')
        state['sequence'] += 1
        return self._put(state, {'IfMatch': etag})

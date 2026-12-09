#!/usr/bin/env python3
"""Records and readers of one deployment that outlive the run that created it: the write-once hold and binding records, the retained stage evidence, the capacity review
digest the teardown fetches, and the live readers (runs, environment guard). Shared by the normal lifecycle (deployment_lifecycle) and the opt-in development
workflows (dev_path); it depends on neither.

Records are SSE-KMS, written once with If-None-Match, under `environments/<env>/dev-path/` (the key predates the normal lifecycle and is kept so existing records stay
readable): `holds/<chain id>.json` and `bindings/<authorization id>.json`.
"""
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

ARN = re.compile(r'arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[a-zA-Z0-9-]+\Z')
SHA256_HEX = re.compile(r'[0-9a-f]{64}\Z')


class DevPathError(ValueError):
    """Carries a fixed reason code, never a value."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _canonical(record):
    return (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()


def error_code(error):
    """The AWS error code of a failed S3 call, from either client the store may be given: the project's AWS CLI adapter (`ChainStoreAwsCli`, which sets a bare `.code`) or a
    boto-style client (`.response['Error']['Code']`). Chain scripts run on the adapter; tests with a boto-shaped fake must not be the only thing that exercises this."""
    code = getattr(error, 'code', None)
    if isinstance(code, str):
        return code
    response = getattr(error, 'response', None)
    return response.get('Error', {}).get('Code') if isinstance(response, dict) else None


class DevStore:
    """Write-once hold and binding records. `client` is the S3 client of the protected chain store; `verifier()` must return exactly True."""
    def __init__(self, client, bucket, account, kms_key_arn, environment, storage_protection_verifier):
        if (not isinstance(bucket, str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', bucket) or
                not isinstance(account, str) or not re.fullmatch(r'[0-9]{12}', account) or
                not isinstance(kms_key_arn, str) or not ARN.fullmatch(kms_key_arn) or kms_key_arn.split(':')[4] != account or
                not isinstance(environment, str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', environment)):
            raise DevPathError('bad_store_configuration')
        self.client, self.bucket, self.account, self.kms_key_arn = client, bucket, account, kms_key_arn
        self.environment, self.verifier = environment, storage_protection_verifier

    def _key(self, kind, name):
        if not re.fullmatch(r'chain-[0-9]{1,20}', name):
            raise DevPathError('bad_identifier')
        return 'environments/%s/dev-path/%s/%s.json' % (self.environment, kind, name)

    def _put_once(self, key, record):
        if self.verifier() is not True:
            raise DevPathError('storage_protection_unverified')
        body = _canonical(record)
        try:
            response = self.client.put_object(Bucket=self.bucket, ExpectedBucketOwner=self.account, Key=key, Body=body, ContentType='application/json',
                                              IfNoneMatch='*', ServerSideEncryption='aws:kms', SSEKMSKeyId=self.kms_key_arn)
        except Exception as error:
            code = error_code(error)
            raise DevPathError('already_written' if code in ('PreconditionFailed', 'ConditionalRequestConflict') else 'write_unconfirmed') from None
        version = response.get('VersionId')
        if not isinstance(version, str) or version in ('', 'null') or response.get('SSEKMSKeyId') != self.kms_key_arn:
            raise DevPathError('write_unconfirmed')
        return hashlib.sha256(body).hexdigest()

    def _get(self, key):
        try:
            stream = self.client.get_object(Bucket=self.bucket, ExpectedBucketOwner=self.account, Key=key)['Body']
            try:
                data = stream.read(1024 * 1024)
            finally:
                if hasattr(stream, 'close'):
                    stream.close()
            return json.loads(data)
        except Exception:
            raise DevPathError('record_missing') from None

    def write_hold(self, record):
        return self._put_once(self._key('holds', record['chain_id']), record)

    def read_hold(self, chain_id):
        record = self._get(self._key('holds', chain_id))
        if record.get('chain_id') != chain_id:
            raise DevPathError('record_differs')
        return record

    def write_binding(self, record):
        return self._put_once(self._key('bindings', record['authorization_id']), record)

    def read(self, authorization_id):
        """The binding of one continuation authorization: the interface `chain_gate` reads (`binding_store.read`)."""
        record = self._get(self._key('bindings', authorization_id))
        if record.get('authorization_id') != authorization_id:
            raise DevPathError('record_differs')
        return record


CAPACITY_PLAN_FIELDS = frozenset({'allowed_addresses', 'apply_timeout_seconds', 'plan_json_path', 'plan_json_sha256', 'plan_path', 'plan_sha256'})


def _review_bytes(document):
    """A review stage as the review runner writes it (indented, newline-terminated). NOT `_canonical`: that one digests the hold and binding records and must not change."""
    return (json.dumps(document, indent=2) + '\n').encode()


def capacity_review_digest(proposed):
    """Digest the capacity review by removing plan-only fields from the proposed stage.

    Use the review runner's serialization so retained reviews and claims name the same document."""
    stage = proposed['stages']['capacity']
    review = dict(proposed, stages={'capacity': {key: value for key, value in stage.items() if key not in CAPACITY_PLAN_FIELDS}})
    return hashlib.sha256(_review_bytes(review)).hexdigest()


def resolve(state, read_json, review_retained, stages):
    """The retained attempts and the capacity review digest the platform review and teardown jobs take as `bundle_sha256`.

    In the orchestrator that input is the capacity review's own digest (`capacity_review.outputs.bundle_sha256`). The capacity plan keeps `plan-evidence.json`, which
    digests its `proposed-stage.json`; the review digest is derived from that proposed stage (see `capacity_review_digest`) after the proposed stage is proved to be the
    retained one, and `review_retained(digest)` proves the review itself is still in the state bucket. The capacity plan keeps no `bundle.tar` and no
    `output-evidence.json`; an earlier version looked for them and refused every held chain."""
    wanted = stages
    if any(not state['stages'].get(stage) for stage in wanted):
        raise DevPathError('earlier_stage_not_applied')
    attempts = {stage: len(state['stages'][stage]) for stage in wanted}
    manifest = read_json('capacity', 'plan', attempts['capacity'], 'plan-evidence.json')
    entry = (manifest or {}).get('files', {}).get('proposed-stage.json')
    if not isinstance(entry, dict) or not isinstance(entry.get('sha256'), str) or not SHA256_HEX.fullmatch(entry['sha256']):
        raise DevPathError('no_capacity_review_digest')
    proposed = read_json('capacity', 'plan', attempts['capacity'], 'proposed-stage.json')
    try:
        proved = isinstance(proposed, dict) and hashlib.sha256(_review_bytes(proposed)).hexdigest() == entry['sha256']
        review = capacity_review_digest(proposed) if proved else None
    except (KeyError, TypeError, ValueError):
        proved, review = False, None
    if not proved:
        raise DevPathError('capacity_proposed_stage_not_the_retained_one')
    if review_retained is not None and not review_retained(review):
        raise DevPathError('capacity_review_not_retained')
    return {'attempts': attempts, 'bundle_sha256': review, 'plan_review_sha256': entry['sha256']}


class _Collectors:
    """The live readers `bind` needs, each read-only: the GitHub runs of this repository, the environment guard object, the platform initialization record
    and the platform layer's Terraform state. Not exercised offline (they call `gh` and S3); every decision made from them is, through injection."""
    run = staticmethod(subprocess.run)

    def __init__(self, store, environment, config):
        self.store, self.environment, self.config = store, environment, config

    def _gh(self, path):
        import subprocess
        result = subprocess.run(['gh', 'api', 'repos/%s/%s' % (self.config['github']['repository'], path)], capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise DevPathError('github_unreadable')
        return json.loads(result.stdout)

    # GitHub builds the list of runs and its total from separate reads, and a run that changes state in between shows up as a list that does not match its total.
    # That is a moment, not a fault: a run that is still inconsistent after a few fresh reads is refused as before (fail closed), so no decision is ever made on a
    # list that did not add up.
    LIST_ATTEMPTS = 4
    LIST_PAUSE_SECONDS = 5

    def list_runs(self):
        for attempt in range(1, self.LIST_ATTEMPTS + 1):
            try:
                return self._list_runs_once()
            except DevPathError as error:
                if error.code != 'github_incomplete' or attempt == self.LIST_ATTEMPTS:
                    raise
                time.sleep(self.LIST_PAUSE_SECONDS)

    def _list_runs_once(self):
        rows = []
        for status in ('in_progress', 'queued', 'waiting', 'pending', 'requested'):
            found = []
            expected_total = None
            for page in range(1, 102):
                result = self._gh('actions/runs?per_page=100&status=%s&page=%d' % (status, page))
                batch, total = result.get('workflow_runs'), result.get('total_count')
                if not isinstance(batch, list) or not isinstance(total, int) or total < 0:
                    raise DevPathError('github_incomplete')
                if expected_total is not None and total != expected_total:
                    raise DevPathError('github_incomplete')
                expected_total = total
                found.extend(batch)
                if len(found) >= total:
                    if len(found) != total or len({r['id'] for r in found}) != total:
                        raise DevPathError('github_incomplete')
                    break
                if not batch:
                    raise DevPathError('github_incomplete')
            else:
                raise DevPathError('github_incomplete')
            rows += [{'id': r['id'], 'status': status, 'path': r.get('path', '')} for r in found]
        return rows

    def get_run(self, run_id):
        return self._gh('actions/runs/%s' % run_id)['status']

    def guard_present(self):
        import kit_environments as ke
        try:
            self.store.client.head_object(Bucket=self.config['aws']['state_bucket'], ExpectedBucketOwner=self.store.account_id,
                                          Key=ke.identifiers(self.environment, self.config)['guard_key'])
            return True
        except Exception as error:
            if error_code(error) in ('404', 'NoSuchKey', 'NotFound'):
                return False
            raise DevPathError('guard_unreadable') from None


    def state_locks(self):
        """The layers whose Terraform state lock object exists, by the same exact-key listing the read-only guard check uses with this role: a failed or incomplete
        listing raises, never reads as absent."""
        import guard_check
        found = []
        for label, key in guard_check.keys_for(self.environment):
            if label.startswith('lock:') and guard_check.present(self.config['aws']['state_bucket'], key, self.run):
                found.append(label.split(':', 1)[1])
        return found

    def capacity_review_retained(self, digest):
        """Whether the capacity review with this digest is still in the state bucket (a head of its stage.json; the one thing the teardown review fetches)."""
        import kit_environments as ke
        key = '%s/reviews/stages/%s/stage.json' % (ke.identifiers(self.environment, self.config)['state_prefix'], digest)
        try:
            self.store.client.head_object(Bucket=self.config['aws']['state_bucket'], ExpectedBucketOwner=self.store.account_id, Key=key)
            return True
        except Exception as error:
            if error_code(error) in ('404', 'NoSuchKey', 'NotFound'):
                return False
            raise DevPathError('capacity_review_unreadable') from None

    def mosip_managed(self):
        """Managed resources in the MOSIP layer's Terraform state (0 when the layer has no state object): the one read that tells a fresh layer from a touched one."""
        import kit_environments as ke
        key = ke.identifiers(self.environment, self.config)['state_prefix'] + '/mosip/terraform.tfstate'
        try:
            stream = self.store.client.get_object(Bucket=self.config['aws']['state_bucket'], ExpectedBucketOwner=self.store.account_id, Key=key)['Body']
        except Exception as error:
            if error_code(error) in ('404', 'NoSuchKey', 'NotFound'):
                return 0
            raise DevPathError('mosip_state_unreadable') from None
        try:
            document = json.loads(stream.read(64 * 1024 * 1024))
        except ValueError:
            raise DevPathError('mosip_state_unreadable') from None
        finally:
            if hasattr(stream, 'close'):
                stream.close()
        resources = document.get('resources') if isinstance(document, dict) else None
        if not isinstance(resources, list):
            raise DevPathError('mosip_state_unreadable')
        return sum(len(row.get('instances') or []) for row in resources if isinstance(row, dict) and row.get('mode') == 'managed')


# ---- command line: real stores. Each command reads only what it needs and prints fixed-vocabulary results. ----

def _listed(store, key):
    """Whether the chain store holds a current version of exactly `key`, from the version listing (see read_json)."""
    marker = {}
    for _ in range(5):
        page = store.client.list_object_versions(Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Prefix=key, **marker)
        if any(row.get('Key') == key and row.get('IsLatest') for row in page.get('Versions', [])):
            return True
        if page.get('IsTruncated') is False:
            return False
        key_marker, version_marker = page.get('NextKeyMarker'), page.get('NextVersionIdMarker')
        if page.get('IsTruncated') is not True or not key_marker or not version_marker:
            raise DevPathError('evidence_listing_incomplete')
        marker = {'KeyMarker': key_marker, 'VersionIdMarker': version_marker}
    raise DevPathError('evidence_listing_incomplete')


def evidence_reader(store, environment, chain_id):
    """`read_json(stage, action, attempt, name)` over the chain's retained evidence: the parsed file, or None when the key does not exist."""
    import chain_stage_interface

    def read_json(stage, action, attempt, name='output-evidence.json'):
        key = chain_stage_interface.evidence_prefix(environment, chain_id, stage, action, attempt) + name
        # Existence comes from the version listing, never from a 404: the chain-store role has s3:ListBucketVersions but not s3:ListBucket, so S3 answers a
        # MISSING key with 403 AccessDenied. A listed key that then cannot be read is a real failure and propagates.
        if not _listed(store, key):
            return None
        stream = store.client.get_object(Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Key=key)['Body']
        try:
            return json.loads(stream.read(1024 * 1024))
        finally:
            if hasattr(stream, 'close'):
                stream.close()
    return read_json

#!/usr/bin/env python3
"""Scan completed Actions logs for values retained by one deployment generation.

Only the source name, secret field label, encoding and counts are reported. Log
bytes and protected values stay in runner memory and are never printed.
"""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_authorization_dispatch as dispatch
import chain_secret_store
import chain_stage_interface
import chain_stage_output
import chain_state_store
import kit_environments as ke
import public_material_scan
import tls_store


RUN_ID = re.compile(r'[0-9]{6,20}\Z')
SAFE_CODE = re.compile(r'[A-Za-z0-9_-]{1,40}\Z')


class ScanFailure(RuntimeError):
    """A phase-tagged failure that carries no command output or secret data."""
    def __init__(self, phase, cause):
        self.phase = phase
        code = getattr(cause, 'code', None)
        if not isinstance(code, str):
            response = getattr(cause, 'response', None)
            error = response.get('Error', {}) if isinstance(response, dict) else {}
            code = error.get('Code') if isinstance(error, dict) else None
        self.code = code if isinstance(code, str) and SAFE_CODE.fullmatch(code) else None
        cause_type = type(cause).__name__
        self.cause_type = cause_type if re.fullmatch(r'[A-Za-z][A-Za-z0-9]{0,39}', cause_type) else 'Error'
        super().__init__(type(cause).__name__)


class StorageAuditFailure(RuntimeError):
    """A fixed safe category for a protected-object metadata mismatch."""
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def parse_run_ids(value):
    """Validate a comma or whitespace separated set of completed run IDs."""
    if not isinstance(value, str):
        raise ValueError('Run IDs are required')
    rows = [part for part in re.split(r'[,\s]+', value.strip()) if part]
    if not rows or any(not RUN_ID.fullmatch(row) for row in rows) or len(rows) != len(set(rows)):
        raise ValueError('Run IDs must be distinct numeric Actions run IDs')
    return rows


def read_run_log(run_id, repository, *, run=subprocess.run):
    """Fetch one completed run log without exposing command output on failure."""
    result = run(['gh', 'run', 'view', run_id, '--repo', repository, '--log'],
                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=900)
    if result.returncode or not isinstance(result.stdout, bytes) or not result.stdout:
        raise ValueError('A requested Actions run log could not be read')
    return result.stdout.decode('utf-8', 'replace')


def _chain_stage_attempts(state, stage):
    attempts = state.get('stages', {}).get(stage, [])
    return len(attempts) if isinstance(attempts, list) else 0


def read_capacity_reviews(environment, chain_id, run_logs, config, store):
    """Read the non-private capacity review files named by this chain's run logs."""
    digests = set()
    for log in run_logs.values():
        for line in log.splitlines():
            start = line.find('{')
            if start < 0:
                continue
            try:
                record = json.loads(line[start:])
            except (TypeError, ValueError):
                continue
            if (isinstance(record, dict) and record.get('chain_id') == chain_id and
                    record.get('stage') == 'capacity' and isinstance(record.get('review_sha256'), str) and
                    re.fullmatch(r'[0-9a-f]{64}', record['review_sha256']) and
                    isinstance(record.get('review_issued_at'), str) and
                    re.fullmatch(r'20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z',
                                 record['review_issued_at'])):
                digests.add(record['review_sha256'])
    if not digests:
        raise ValueError('The capacity review digest is absent from the supplied run logs')
    bucket = config['aws']['state_bucket']
    sources = {}
    for digest in sorted(digests):
        prefix = 'environments/%s/reviews/stages/%s/' % (environment, digest)
        for name in ('stage.json', 'machines.tfvars.json'):
            response = store.client.get_object(Bucket=bucket, ExpectedBucketOwner=store.account_id,
                                               Key=prefix + name)
            body = response.get('Body')
            try:
                raw = body.read(16 * 1024 * 1024 + 1)
            finally:
                if body is not None and hasattr(body, 'close'):
                    body.close()
            if not isinstance(raw, bytes) or not raw or len(raw) > 16 * 1024 * 1024:
                raise ValueError('A capacity review file is unavailable or malformed')
            sources['capacity-review-' + digest + '/' + name] = raw.decode('utf-8', 'replace')
    return sources


def audit_cluster_review_storage(environment, chain_id, run_logs, store):
    """Verify platform/MOSIP reviews and saved plans are encrypted and within the object size limit."""
    reviews = {}
    for log in run_logs.values():
        for line in log.splitlines():
            start = line.find('{')
            if start < 0:
                continue
            try:
                record = json.loads(line[start:])
            except (TypeError, ValueError):
                continue
            if not isinstance(record, dict) or record.get('chain_id') != chain_id:
                continue
            stage = record.get('stage')
            attempt = record.get('attempt')
            review_sha = record.get('review_sha256')
            bundle_sha = record.get('bundle_sha256')
            issued = record.get('review_issued_at')
            if (stage not in ('platform', 'mosip') or not isinstance(attempt, int) or attempt < 1 or
                    not isinstance(review_sha, str) or not re.fullmatch(r'[0-9a-f]{64}', review_sha) or
                    not isinstance(bundle_sha, str) or not re.fullmatch(r'[0-9a-f]{64}', bundle_sha) or
                    not isinstance(issued, str) or not re.fullmatch(
                        r'20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', issued)):
                continue
            reviews[(stage, attempt, review_sha, bundle_sha)] = None
    object_count = 0
    total_bytes = 0
    for stage, attempt, review_sha, bundle_sha in sorted(reviews):
        prefix = chain_stage_interface.evidence_prefix(environment, chain_id, stage, 'plan', attempt)
        for name in ('bundle.tar', 'stage.json', 'prepared.tfplan', 'prepared-plan.json',
                     'proposed-stage.json', 'plan-evidence.json'):
            try:
                head = store.client.head_object(Bucket=store.bucket, ExpectedBucketOwner=store.account_id,
                                                Key=prefix + name)
            except Exception as exc:
                response = getattr(exc, 'response', None)
                error = response.get('Error', {}) if isinstance(response, dict) else {}
                code = error.get('Code') if isinstance(error, dict) else None
                if not isinstance(code, str) or not SAFE_CODE.fullmatch(code):
                    code = type(exc).__name__
                raise StorageAuditFailure('head-' + code) from None
            length = head.get('ContentLength')
            if type(length) is not int or length < 1 or length > chain_stage_output.MAX_BYTES:
                raise StorageAuditFailure('object-size')
            if (head.get('ServerSideEncryption') != 'aws:kms' or
                    head.get('SSEKMSKeyId') != store.kms_key_arn):
                raise StorageAuditFailure('object-encryption')
            object_count += 1
            total_bytes += length
    return {'object_count': object_count, 'total_bytes': total_bytes,
            'max_object_bytes': chain_stage_output.MAX_BYTES}


def collect_protected_values(environment, chain_id, *, config=None, store=None):
    """Read the current generation's secret sources and retained host handoff."""
    if not isinstance(chain_id, str) or not re.fullmatch(r'chain-[0-9]{6,20}', chain_id):
        raise ValueError('A valid chain ID is required')
    config = config or ke.load()
    store = store or dispatch.authorization_store(environment, config)
    verifier = {'storage_protection_verifier': store.storage_protection_verifier}
    common = (store.client, store.bucket, store.account_id, store.kms_key_arn, environment)
    state, _, _ = chain_state_store.ChainStateStore(*common, chain_id, **verifier).read()
    generation = state['deployment_generation']
    secret_store = chain_secret_store.ChainSecretStore(*common, generation, **verifier)

    values = {}
    credentials = json.loads(secret_store.read('runner-inputs')[0])
    values['generated.runner-inputs'] = credentials
    values['generated.saml-signing'] = json.loads(secret_store.read('saml-signing')[0])
    values['generated.ssh-private-key'] = secret_store.read('ssh-private-key')[0].decode('utf-8', 'replace')

    selected = ke.environment(environment, config)
    domain = environment + '.' + selected.get('dns_suffix', config['dns']['dns_suffix'])
    for cluster in tls_store.CLUSTERS[selected['profile']]:
        certificate, private_key = tls_store.read_pair(store.client, store.bucket, store.account_id,
                                                        environment, cluster)
        tls_store.validate(certificate, private_key, domain)
        values['external.tls.' + cluster + '.certificate'] = certificate.decode('utf-8', 'replace')
        values['external.tls.' + cluster + '.private_key'] = private_key.decode('utf-8', 'replace')

    hosts_attempts = _chain_stage_attempts(state, 'hosts')
    for attempt in range(1, hosts_attempts + 1):
        try:
            password = chain_stage_output.read(environment, chain_id, 'hosts', 'deploy', attempt,
                                               'hosts/postgres.password', store=store)
        except Exception:
            continue
        values['generated.hosts-postgres-password-attempt-' + str(attempt)] = password.decode('utf-8', 'replace')
    if hosts_attempts and not any(label.startswith('generated.hosts-postgres-password-') for label in values):
        raise ValueError('The retained hosts password handoff is unavailable')
    return values


def scan_chain(environment, chain_id, run_ids, repository, repository_secrets, *, config=None, store=None,
               log_reader=read_run_log, review_reader=read_capacity_reviews):
    """Return safe findings and scan counts for one chain's public Actions logs."""
    ids = parse_run_ids(run_ids) if isinstance(run_ids, str) else list(run_ids)
    if not ids or any(not isinstance(row, str) or not RUN_ID.fullmatch(row) for row in ids) or len(ids) != len(set(ids)):
        raise ValueError('Distinct numeric Actions run IDs are required')
    if not isinstance(repository, str) or not repository or '/' not in repository:
        raise ValueError('A repository is required')
    config = config or ke.load()
    try:
        store = store or dispatch.authorization_store(environment, config)
    except Exception as exc:
        raise ScanFailure('protected-store-setup', exc) from None
    try:
        protected = collect_protected_values(environment, chain_id, config=config, store=store)
    except Exception as exc:
        raise ScanFailure('protected-values', exc) from None
    secrets = dict(protected)
    for label, value in (repository_secrets or {}).items():
        if isinstance(value, str) and value:
            secrets['repository.' + label] = value
    try:
        sources = {'run-' + run_id + '.log': log_reader(run_id, repository) for run_id in ids}
    except Exception as exc:
        raise ScanFailure('actions-logs', exc) from None
    try:
        sources.update(review_reader(environment, chain_id, sources, config, store))
    except Exception as exc:
        raise ScanFailure('capacity-review-files', exc) from None
    try:
        protected_storage = audit_cluster_review_storage(environment, chain_id, sources, store)
    except Exception as exc:
        raise ScanFailure('protected-review-storage', exc) from None
    try:
        findings = public_material_scan.scan(secrets, sources)
    except Exception as exc:
        raise ScanFailure('matching', exc) from None
    unscanned = public_material_scan.too_short(secrets)
    safe_findings = [{'source': source, 'label': label, 'encoding': encoding}
                     for source, label, encoding in findings]
    return {'passed': not safe_findings and not unscanned,
            'run_count': len(ids), 'secret_value_count': len(dict(public_material_scan.flatten(secrets))),
            'source_count': len(sources), 'finding_count': len(safe_findings),
            'protected_cluster_object_count': protected_storage['object_count'],
            'protected_cluster_object_bytes': protected_storage['total_bytes'],
            'protected_cluster_max_object_bytes': protected_storage['max_object_bytes'],
            'unscanned_labels': [label for label in unscanned if public_material_scan.safe_label(label)],
            'findings': safe_findings}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--run-ids', required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    repository_secrets = {name: os.environ.get(name) for name in (
        'KIT_WIREGUARD_CONFIG', 'ESIGNET_CAPTCHA_SITE_KEY', 'ESIGNET_CAPTCHA_SECRET_KEY',
        'KIT_TLS_MAIN_CERT', 'KIT_TLS_MAIN_KEY', 'KIT_TLS_OBSERV_CERT', 'KIT_TLS_OBSERV_KEY')}
    try:
        result = scan_chain(args.environment, args.chain_id, args.run_ids,
                            os.environ.get('GITHUB_REPOSITORY', ''), repository_secrets)
    except Exception as exc:
        # Keep errors free of command output, values, and user-controlled text.
        if isinstance(exc, ScanFailure):
            detail = 'phase=' + exc.phase
            if exc.code:
                detail += ' code=' + exc.code
            detail += ' type=' + exc.cause_type
        else:
            detail = 'phase=validation type=' + type(exc).__name__
        parser.error('Public-material scan failed closed (' + detail + ')')
    print(json.dumps(result, sort_keys=True))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())

"""Fail-closed runtime outcome assertions for the composed reference platform.

These checks consume explicit API snapshots from the guarded runner. They do
not create resources, infer successful initialization from Job completion, or
claim full MOSIP journey compatibility.
"""
import hashlib
import json
import re


import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import reference_identity

def assert_storage(snapshot, expected):
    """Bind each cluster's CSI classes, claims and retained data to expectations."""
    if set(snapshot) != {'main', 'observ'} or set(expected) != {'main', 'observ'}:
        raise ValueError('Both independently owned clusters are required')
    result = {}
    for cluster in ('main', 'observ'):
        data = snapshot[cluster]
        if not expected[cluster].get('context_cluster') or data.get('context_cluster') != expected[cluster]['context_cluster']:
            raise ValueError('Kubernetes context points at the wrong cluster')
        if not expected[cluster].get('nodes') or len(set(expected[cluster]['nodes'])) != len(expected[cluster]['nodes']) or data.get('nodes') != expected[cluster]['nodes']:
            raise ValueError('Kubernetes node ownership differs from reviewed inventory')
        classes = {row['name']: row for row in data.get('storage_classes', [])}
        required = expected[cluster]['storage_classes']
        if not required or any(name not in classes or classes[name].get('provisioner') != 'nfs.csi.k8s.io' for name in required):
            raise ValueError('Required NFS CSI storage classes are unavailable')
        claims = {row['name']: row for row in data.get('claims', [])}
        original = expected[cluster]['original_data_sha256']
        if not original or any(not re.fullmatch('[0-9a-f]{64}', v) for v in original.values()):
            raise ValueError('Original retained data hashes are required')
        for name, digest in original.items():
            claim = claims.get(name)
            if not claim or claim.get('phase') != 'Bound' or claim.get('pv_server') != expected[cluster]['nfs_server'] or claim.get('pv_share') != expected[cluster]['nfs_share'] or claim.get('data_sha256') != digest:
                raise ValueError('PVC binding or original NFS data differs from review')
        result[cluster] = {'nodes': len(data['nodes']), 'storage_classes': sorted(required), 'original_claims': len(original)}
    return result


def assert_bootstrap_outcomes(outcomes, expected, reports):
    """Require recorded SQL/master-data outcomes and ready dependency services."""
    required = {'postgres_schema', 'postgres_masterdata', 'keycloak_database', 'keycloak_realm'}
    if set(outcomes.get('initializations', {})) != required:
        raise ValueError('Every declared database and identity initialization needs an outcome')
    if set(expected) != {'initializations', 'services'} or set(expected['initializations']) != required or set(reports) != required:
        raise ValueError('Independent reviewed initialization pins and collected reports are required')
    for name, outcome in outcomes['initializations'].items():
        if outcome.get('status') != 'verified' or not outcome.get('result_sha256') or not re.fullmatch('[0-9a-f]{64}', outcome['result_sha256']):
            raise ValueError('Initialization requires a verified result report, not Job completion')
        version = expected['initializations'][name]
        if not isinstance(version, str) or not version.strip() or outcome.get('applied_version') != version or outcome.get('expected_version') != version:
            raise ValueError('Initialization version/result does not match the independently reviewed pin')
        report = reports[name]
        if not isinstance(report, bytes) or hashlib.sha256(report).hexdigest() != outcome['result_sha256']:
            raise ValueError('Initialization report digest differs from collected bytes')
        result = json.loads(report)
        if not isinstance(result, dict) or result.get('applied_version') != version or result.get('status') != 'verified':
            raise ValueError('Collected report does not verify the reviewed initialization version')
    services = {'postgres', 'activemq', 'kafka', 'elasticsearch', 'keycloak', 'minio', 'nginx'}
    if set(outcomes.get('services', {})) != services or set(expected['services']) != services:
        raise ValueError('Required broker, search, identity and routing service set is incomplete')
    for name, item in outcomes['services'].items():
        endpoints = expected['services'][name]
        if not isinstance(endpoints, list) or not endpoints or any(not isinstance(e, str) or not e.strip() for e in endpoints):
            raise ValueError('Independent reviewed service endpoints are required')
        if item.get('ready') is not True or item.get('endpoints') != endpoints or item.get('expected_endpoints') != endpoints:
            raise ValueError('Required external service is not ready at its declared endpoints')
    return {'initializations_verified': sorted(required), 'services_ready': sorted(services)}


def assert_rancher_generated(releases, expected, cluster_identity, expected_cluster_id):
    """Check Rancher-owned generated releases, exact pins and active import identity."""
    if not isinstance(expected_cluster_id, str) or not expected_cluster_id.strip() or cluster_identity.get('id') != expected_cluster_id or cluster_identity.get('expected_id') != expected_cluster_id or cluster_identity.get('name') != reference_identity()['id'] or cluster_identity.get('state') != 'active':
        raise ValueError('Imported Rancher cluster is not the reviewed active identity')
    actual = {row['name']: row for row in releases}
    if len(actual) != len(releases) or set(actual) != set(expected) or not expected:
        raise ValueError('Rancher-generated release set differs from reviewed closure')
    for name, pin in expected.items():
        row = actual[name]
        if row.get('owner') != 'rancher' or row.get('version') != pin['version'] or row.get('images') != pin['images'] or not pin['images']:
            raise ValueError('Generated Rancher release version or digest-bound images differ')
        if not isinstance(pin.get('version'), str) or not pin['version'].strip() or any(not re.fullmatch(r'[^\s]+@sha256:[0-9a-f]{64}', image) for image in row['images']):
            raise ValueError('Generated controller image is not digest pinned')
        if row.get('ready') is not True or row.get('reconciled') is not True:
            raise ValueError('Rancher-generated release has not reconciled successfully')
    return {'cluster_id': cluster_identity['id'], 'generated_releases': sorted(expected), 'reconciled': True}


def assert_normal_reapply(before, after, expected_credential_names):
    """Reject credential rotation, reinitialization or any non-convergent outcome."""
    if not expected_credential_names or len(set(expected_credential_names)) != len(expected_credential_names):
        raise ValueError('Complete independent credential name inventory required')
    for snapshot in (before, after):
        fingerprints = snapshot.get('credential_fingerprints')
        if not isinstance(fingerprints, dict) or set(fingerprints) != set(expected_credential_names) or any(not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value) for value in fingerprints.values()):
            raise ValueError('Every expected retained credential needs a SHA256 fingerprint')
    if before.get('credential_fingerprints') != after.get('credential_fingerprints'):
        raise ValueError('Normal reapply rotated retained credentials')
    if after.get('destructive_initializations') != []:
        raise ValueError('Normal reapply performed destructive initialization')
    if before.get('managed_state_sha256') != after.get('managed_state_sha256'):
        raise ValueError('Normal reapply did not converge to the same managed state')
    if not re.fullmatch('[0-9a-f]{64}', after.get('managed_state_sha256', '')):
        raise ValueError('A reviewed managed state fingerprint is required')
    return {'credentials_retained': True, 'destructive_initializations': 0, 'converged': True}

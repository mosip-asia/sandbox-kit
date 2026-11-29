"""Bind protected host handoffs and compiled source inputs to platform tfvars."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import reference_identity

GROUPS = {
    'observation': ({'ingress-nginx', 'rancher', 'keycloak'}, {'ingress-nginx', 'rancher', 'keycloak'}),
    'prerequisites': ({'rancher-monitoring-crd', 'rancher-monitoring', 'istio-operator', 'elasticsearch',
                       'rancher-logging-crd', 'rancher-logging', 'istio-addons-logging'},
                      {'global', 'mesh', 'httpbin', 'rancher-monitoring-crd', 'rancher-monitoring',
                       'elasticsearch', 'logging-init', 'rancher-logging-crd', 'rancher-logging', 'istio-addons-logging'}),
    'external': ({'keycloak', 'keycloak-init', 'softhsm-kernel', 'softhsm-ida', 'minio', 'clamav', 'activemq',
                  'kafka', 'kafka-ui', 'landing-page', 'istio-addons-psql', 'istio-addons-iam',
                  'istio-addons-minio', 'istio-addons-kafka', 'postgres-init'},
                 {'bootstrap', 'postgres-credential', 'postgres-init', 'keycloak', 'keycloak-init',
                  'softhsm-kernel', 'softhsm-ida', 'minio', 'clamav', 'activemq', 'kafka', 'kafka-ui',
                  'landing-page', 'istio-addons-psql', 'istio-addons-iam', 'istio-addons-minio', 'istio-addons-kafka'})
}


def file_sha(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def _regular(path, private=False):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected an existing regular input file')
    if private and path.stat().st_mode & 0o077:
        raise ValueError('Sensitive input must have owner-only permissions')
    return path.resolve()


def _artifact_map(group, rows, private):
    charts, inputs = GROUPS[group]
    if set(rows) != {'chart_paths', 'inputs'} or set(rows['chart_paths']) != charts or set(rows['inputs']) != inputs:
        raise ValueError('Compiled ' + group + ' input keys do not match Terraform owners')
    chart_paths = {}
    for name, record in rows['chart_paths'].items():
        if set(record) != {'path', 'sha256'} or not re.fullmatch('[0-9a-f]{64}', record['sha256']):
            raise ValueError('Chart package path and reviewed digest required')
        path = _regular(record['path'])
        if file_sha(path) != record['sha256']:
            raise ValueError('Chart package changed after review')
        chart_paths[name] = str(path)
    inputs_out = {}
    for name, record in rows['inputs'].items():
        if set(record) != {'path', 'sha256'} or not re.fullmatch('[0-9a-f]{64}', record['sha256']):
            raise ValueError('Compiled input path and reviewed digest required')
        path = _regular(record['path'], private=private)
        if file_sha(path) != record['sha256']:
            raise ValueError('Compiled input changed after review')
        inputs_out[name] = {'path': str(path), 'sha256': record['sha256']}
    return {'chart_paths': chart_paths, 'inputs': inputs_out}


def build_tfvars(configuration, handoffs, artifacts, private=True):
    """Return exact Terraform platform-layer variables after checking every path/hash."""
    required_config = {'environment_id', 'shared_base_id', 'profile', 'dns_suffix', 'tags', 'environment_vms',
                       'shared_vms', 'shared_inventory_complete', 'workload_settings'}
    if set(configuration) - {'capabilities'} != required_config or configuration['environment_id'] != reference_identity()['id'] or configuration['profile'] != 'rdi-reference' or configuration['dns_suffix'] != reference_identity()['dns_suffix']:
        raise ValueError('Terraform configuration differs from the registered reference environment')
    reserved_tags = {'KitEnvironment', 'KitSharedBase', 'KitProfile', 'ManagedBy', 'created-by-sandbox-kit', 'sandbox-kit-environment'}
    if not isinstance(configuration['tags'], dict) or reserved_tags.intersection(configuration['tags']):
        raise ValueError('Ownership tags are derived by the environment contract; user overrides are forbidden')
    if set(handoffs) != {'main_kubeconfig', 'observ_kubeconfig', 'main_nfs_server', 'observ_nfs_server'}:
        raise ValueError('Separate cluster kubeconfigs and both owned NFS endpoints are required')
    kubeconfigs = {}
    for key in ('main_kubeconfig', 'observ_kubeconfig'):
        row = handoffs[key]
        if set(row) != {'path', 'sha256'} or not re.fullmatch('[0-9a-f]{64}', row['sha256']):
            raise ValueError('Protected kubeconfig handoff with digest required')
        path = _regular(row['path'], private=True)
        if file_sha(path) != row['sha256']:
            raise ValueError('Kubeconfig changed after host transport review')
        kubeconfigs[key] = path
    if kubeconfigs['main_kubeconfig'] == kubeconfigs['observ_kubeconfig']:
        raise ValueError('Main and OBS require separate kubeconfigs')
    servers = {}
    for key in ('main_nfs_server', 'observ_nfs_server'):
        value = handoffs[key]
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError('NFS endpoints must be explicit private IP addresses') from exc
        if not address.is_private:
            raise ValueError('NFS endpoints must be private')
        servers[key] = str(address)
    if servers['main_nfs_server'] == servers['observ_nfs_server']:
        raise ValueError('Main and OBS storage require distinct support hosts')
    if set(artifacts) != {'lock_path', 'postrenderer_path', 'storage_chart', 'observation', 'prerequisites', 'external'}:
        raise ValueError('Platform artifact manifest has unexpected or missing groups')
    lock_path = _regular(artifacts['lock_path'])
    renderer = _regular(artifacts['postrenderer_path'])
    from esignet_contract import capability, assert_configuration, verify_extension
    lock = json.loads(lock_path.read_bytes())
    assert_configuration({'domain': configuration['environment_id'] + '.' + configuration['dns_suffix'],
                          'capabilities': configuration.get('capabilities', {})}, lock)
    if capability(configuration):
        verify_extension(lock, json.loads((KIT / 'upstream-lock.json').read_bytes()))
    elif lock_path != (KIT / 'upstream-lock.json').resolve():
        raise ValueError('Disabled eSignet requires the unchanged baseline lock')
    if renderer != (KIT / 'scripts/operations/pin_manifest_images.py').resolve():
        raise ValueError('Only the current reviewed Kit lock and postrenderer are allowed')
    storage = artifacts['storage_chart']
    if set(storage) != {'path', 'sha256'} or storage['sha256'] != 'b629c5fa9543223339952d9f7c478189c2e8f8695846f513b8d2a45ded7a5ac9':
        raise ValueError('Storage chart must match the locked NFS CSI package')
    storage_path = _regular(storage['path'])
    if file_sha(storage_path) != storage['sha256']:
        raise ValueError('Storage chart changed after review')
    reference = {
        'main_kubeconfig_path': str(kubeconfigs['main_kubeconfig']),
        'observation_kubeconfig_path': str(kubeconfigs['observ_kubeconfig']),
        'lock_path': str(lock_path), 'postrenderer_path': str(renderer),
        'storage': {'chart_path': str(storage_path), 'main_server': servers['main_nfs_server'],
                    'observation_server': servers['observ_nfs_server']},
        'observation': _artifact_map('observation', artifacts['observation'], private),
        'prerequisites': _artifact_map('prerequisites', artifacts['prerequisites'], private),
        'external': _artifact_map('external', artifacts['external'], private),
    }
    return {'configuration': configuration, 'reference': reference}


def write_tfvars(path, variables):
    path = Path(path)
    if path.exists() or path.is_symlink():
        raise ValueError('Use a fresh output path for protected platform tfvars')
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.parent.stat().st_mode & 0o077:
        raise ValueError('Terraform input directory must be private')
    with open(path, 'x', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
        json.dump(variables, stream)
        stream.write('\n')
    return {'path': str(path.resolve()), 'sha256': file_sha(path), 'mode': '0600'}


def verify_tfvars_artifact(record, reviewed_sha256):
    """Recheck the protected tfvars artifact immediately before a plan/apply callback."""
    if set(record) != {'path', 'sha256', 'mode'} or record['mode'] != '0600' or not re.fullmatch('[0-9a-f]{64}', record['sha256']):
        raise ValueError('Reviewed private tfvars artifact record required')
    if not re.fullmatch('[0-9a-f]{64}', reviewed_sha256) or record['sha256'] != reviewed_sha256:
        raise ValueError('Platform tfvars digest differs from the protected execution review')
    path = _regular(record['path'], private=True)
    if file_sha(path) != record['sha256']:
        raise ValueError('Platform tfvars changed after its input review')
    value = json.loads(path.read_bytes())
    if set(value) != {'configuration', 'reference'}:
        raise ValueError('Platform tfvars must contain only the reviewed configuration and reference inputs')
    if value['configuration'].get('environment_id') != reference_identity()['id'] or value['configuration'].get('profile') != 'rdi-reference':
        raise ValueError('Platform tfvars target a different environment or profile')
    return {'path': str(path), 'sha256': record['sha256'], 'verified': True}

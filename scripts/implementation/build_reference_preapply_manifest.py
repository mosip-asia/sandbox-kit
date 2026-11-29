#!/usr/bin/env python3
"""Build a protected, values-free pre-apply resource and input review manifest."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from kit_environments import reference_identity

KIT = Path(__file__).resolve().parents[2]
SOURCE_TOPOLOGY = KIT / 'terraform/environments/rdi-reference/source-topology.example.tfvars'
REQUIRED = {
    'execution_review': 'execution-review.json',
    'terraform_configuration': 'terraform-configuration.json',
    'ssh_private_key': 'ssh/id_ed25519',
    'main_tls_certificate': 'tls/main.crt',
    'main_tls_private_key': 'tls/main.key',
    'observation_tls_certificate': 'tls/observ.crt',
    'observation_tls_private_key': 'tls/observ.key',
    'main_credentials': 'credentials/main.json',
    'observation_credentials': 'credentials/observation.json',
    'external_credentials': 'credentials/external.json',
    'prerequisite_credentials': 'credentials/prerequisites.json',
    'mosip_credentials': 'credentials/mosip.json',
    'network_egress_review': 'network-egress.json',
    'saml_signing_certificate': 'rancher/saml-signing.crt',
    'saml_signing_private_key': 'rancher/saml-signing.key',
}
RUNTIME_HANDOFFS = {
    'host_inventory': 'host-inventory.json',
    'main_kubeconfig': 'runtime/main.kubeconfig',
    'observation_kubeconfig': 'runtime/observ.kubeconfig',
    'postgres_password': 'runtime/postgres.password',
    'bound_external_credentials': 'runtime/bound-external-credentials.json',
    'rancher_registration': 'runtime/rancher-registration.json',
    'rancher_token': 'runtime/rancher.token',
    'platform_saved_plan_review': 'runtime/platform-plan-review.json',
    'mosip_saved_plan_review': 'runtime/mosip-plan-review.json',
}
INSTANCE_VCPUS = {'t3a.2xlarge': 8, 't3a.large': 2, 't3a.medium': 2}


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def topology():
    source = SOURCE_TOPOLOGY.read_text()
    rows = re.findall(r'^    ([a-z-]+)\s*= \{ count = ([0-9]+), roles = \[[^]]+\], instance_type = "([^"]+)", root_disk_gib = ([0-9]+), data_disks = \{(.*)\} \}$', source, re.M)
    if len(rows) != 6:
        raise ValueError('Source topology groups changed; review the parser and inventory')
    vms = vcpus = root_gib = data_gib = data_disks = 0
    groups = []
    for name, count_text, instance_type, root_text, disks_text in rows:
        count, root = int(count_text), int(root_text)
        if instance_type not in INSTANCE_VCPUS:
            raise ValueError('Unreviewed instance type in source topology')
        disks = [(int(size), disk_type) for size, disk_type in re.findall(r'size_gib = ([0-9]+), type = "([^"]+)"', disks_text)]
        groups.append({'name': name, 'count': count, 'instance_type': instance_type,
                       'vcpus_each': INSTANCE_VCPUS[instance_type], 'root_disk_gib_each': root,
                       'data_disk_count_each': len(disks), 'data_disk_gib_each': sum(size for size, _ in disks)})
        vms += count
        vcpus += count * INSTANCE_VCPUS[instance_type]
        root_gib += count * root
        data_gib += count * sum(size for size, _ in disks)
        data_disks += count * len(disks)
    # Access VM is an explicit extra in the prior one-environment capacity review.
    access = {'count': 1, 'instance_type': 't3a.medium', 'vcpus': 2, 'root_disk_gib': 64}
    total = {'vms': vms + access['count'], 'vcpus': vcpus + access['vcpus'],
             'disks': vms + data_disks + access['count'],
             'ebs_gib': root_gib + data_gib + access['root_disk_gib']}
    if (vms, vcpus, data_disks, root_gib + data_gib, total) != (11, 82, 4, 1186,
            {'vms': 12, 'vcpus': 84, 'disks': 16, 'ebs_gib': 1250}):
        raise ValueError('Derived capacity differs from the previously reviewed one-environment envelope')
    return {'workload_groups': groups, 'workload': {'vms': vms, 'vcpus': vcpus, 'data_disks': data_disks,
            'root_and_data_ebs_gib': root_gib + data_gib}, 'access_vm': access, 'peak': total}


def inspect_inputs(root, required=REQUIRED):
    rows = []
    for name, relative in required.items():
        path = root / relative
        safe = not root.is_symlink() and root.is_dir() and root.stat().st_mode & 0o077 == 0
        current = root
        for part in Path(relative).parts[:-1]:
            current = current / part
            if not current.exists():
                safe = False
                break
            if current.is_symlink() or not current.is_dir() or current.stat().st_mode & 0o077:
                safe = False
                break
        safe = bool(safe and path.is_file() and not path.is_symlink())
        mode = path.stat().st_mode if safe else None
        protected = bool(safe and mode & 0o077 == 0)
        rows.append({'name': name, 'relative_path': relative,
                     'status': 'present_protected' if protected else 'missing_or_unprotected',
                     'sha256': sha(path) if protected else None,
                     'bytes': path.stat().st_size if protected else None})
    return rows


def build_manifest(protected_root):
    if protected_root.is_symlink():
        raise ValueError('Protected input root cannot be a symlink')
    present = inspect_inputs(protected_root)
    source_paths = ['upstream-lock.json', 'terraform/layers/platform/main.tf',
                    'terraform/layers/platform/reference.tf', 'terraform/modules/reference-platform/main.tf',
                    'scripts/operations/reference_transport.py', 'scripts/operations/reference_execution.py',
                    'scripts/operations/reference_acceptance.py', 'scripts/operations/reference_inputs.py',
                    'scripts/implementation/build_external_inputs.py',
                    'scripts/implementation/build_observation_inputs.py', 'scripts/implementation/build_prerequisite_inputs.py']
    source_paths.extend(['scripts/implementation/build_reference_preapply_manifest.py', 'scripts/implementation/build_mosip_inputs.py',
                         'scripts/operations/reference_runtime.py', 'scripts/operations/reference_collectors.py',
                         'scripts/operations/reference_isolation.py', 'scripts/operations/reference_initialization.py', 'scripts/operations/reference_checkpoints.py', 'scripts/operations/reference_checkpoint_store.py', 'scripts/operations/reference_postgres.py',
                         'scripts/implementation/check_reference_preapply.py', 'scripts/implementation/check_reference_postgres_local.py', 'scripts/implementation/build_reference_schema_contracts.py',
                         'scripts/implementation/build_reference_iam_contract.py', 'scripts/implementation/build_reference_constraints.py',
                         'scripts/implementation/prepare_reference_input_layout.py', 'scripts/operations/reference_bootstrap.py',
                         'scripts/operations/reference_iam.py', 'scripts/operations/rancher_http.py', 'scripts/operations/rancher_integration.py',
                         'scripts/implementation/validate_reference_production_inputs.py', 'terraform/layers/mosip/applications.tf',
                         'terraform/modules/mosip-applications/main.tf', 'terraform/modules/mosip-copy/main.tf',
                         'terraform/modules/mosip-release/main.tf', 'terraform/modules/job-gate/main.tf',
                         'terraform/modules/prerequisite-manifests/chart/templates/resources.yaml'])
    source_paths.extend(['scripts/operations/reference_first_run.py', 'scripts/operations/reference_stages.py', '.github/workflows/sandbox-kit-reference-stages.yml'])
    source_hashes = {name: sha(KIT / name) for name in source_paths}
    lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
    from validate_reference_production_inputs import audit
    semantic_audit = audit(protected_root)
    return {
        'schema_version': 1,
        'status': 'pre_apply_manifest_only',
        'kit_revision': subprocess.check_output(['git', '-C', str(KIT), 'rev-parse', 'HEAD'], text=True).strip(),
        'source_hashes': source_hashes,
        'upstream_lock_sha256': sha(KIT / 'upstream-lock.json'),
        'source_pins': lock['sources'],
        'capacity': topology(),
        'terraform_owners': [
            {'owner': 'shared-base', 'scope': 'shared-sandbox-kit', 'resources': [
                'one WireGuard access EC2 instance and encrypted root EBS',
                'one VPC, one internet gateway, two public and two private subnets',
                'public/private route tables and subnet associations',
                'WireGuard security group, SSM role, policy attachment and instance profile',
                'optional NAT gateway and Elastic IP; enabled state requires an explicit reviewed input',
            ], 'source': 'terraform/layers/shared-base and modules/shared-access/shared-egress'},
            {'owner': 'reference-machines', 'scope': reference_identity()['id'] + ' environment', 'resources': [
                'one environment SSH key pair and one private-only security group',
                '11 workload EC2 instances and 15 encrypted root/data EBS volumes',
            ], 'source': 'terraform/layers/machines and modules/foundation-hosts'},
            {'owner': 'main-storage', 'cluster': 'main', 'release_owner': 'Kit Terraform'},
            {'owner': 'observation-storage', 'cluster': 'observ', 'release_owner': 'Kit Terraform'},
            {'owner': 'observation', 'cluster': 'observ', 'releases': ['ingress-nginx', 'rancher', 'keycloak']},
            {'owner': 'platform-prerequisites', 'cluster': 'main', 'groups': ['global', 'istio', 'httpbin', 'monitoring', 'logging']},
            {'owner': 'external-services', 'cluster': 'main', 'helm_releases': 15, 'bootstrap_resources': 6},
            {'owner': 'mosip-applications', 'cluster': 'main', 'helm_releases': 67, 'retained_conf_secrets_owners': 1, 'runtime_accepted': False},
            {'owner': 'rancher-generated-system-components', 'cluster': 'observ', 'release_owner': 'Rancher; must not be installed a second time by Kit'},
        ],
        'required_protected_inputs': present,
        'runtime_handoffs_after_capacity': inspect_inputs(protected_root, RUNTIME_HANDOFFS),
        'production_semantic_audit': semantic_audit,
        'input_inspection_scope': 'Protected file inventory plus credential consistency and certificate pairing, validity and DNS checks; remaining semantic and runtime checks are explicit',
        'protected_input_count': len(present),
        'protected_input_ready_count': sum(row['status'] == 'present_protected' for row in present),
        'actual_plan': {'created': False, 'mock_capacity_checks_passed': True,
                        'mock_provider_plan_is_live_plan': False},
        'apply_authorized': False,
        'quota_request_submitted': False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--protected-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    manifest = build_manifest(args.protected_root)
    args.output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if args.output.parent.stat().st_mode & 0o077:
        raise ValueError('Output directory must be private')
    with open(args.output, 'x', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
        json.dump(manifest, stream, indent=2)
        stream.write('\n')
    print(json.dumps({'status': manifest['status'], 'input_slots': manifest['protected_input_count'],
                      'inputs_ready': manifest['protected_input_ready_count'],
                      'peak_vcpus': manifest['capacity']['peak']['vcpus'],
                      'manifest_sha256': sha(args.output), 'output_path': str(args.output)}))


if __name__ == '__main__':
    main()

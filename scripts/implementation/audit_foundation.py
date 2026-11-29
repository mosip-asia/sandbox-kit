#!/usr/bin/env python3
"""Capture pinned public foundation source fingerprints and review findings."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

INFRA = "9b708fefbda9af5dd0b566317a2ce3b25d76dfe9"
K8S = "3c6e5c4e379e0f26bfa9cf31ad762d9037764bc1"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--infra", type=Path, required=True)
    p.add_argument("--k8s-infra", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    paths = {
        "infra": [
            "terraform/modules/aws/aws-main.tf",
            "terraform/modules/aws/aws-resource-creation/aws-resource-creation-main.tf",
            "terraform/modules/aws/aws-resource-creation/variables.tf",
            "terraform/modules/aws/nfs-setup/nfs-setup-main.tf",
            "terraform/modules/aws/nfs-setup/nfs-csi.sh",
            "terraform/modules/aws/nginx-setup/nginx-setup.sh",
            "terraform/modules/aws/postgresql-setup/main.tf",
            "terraform/modules/aws/postgresql-setup/postgresql-setup.sh",
            "terraform/modules/aws/activemq-setup/activemq-setup.yml",
            "Helmsman/utils/ansible/postgresql-setup.yml",
            "Helmsman/utils/keycloak-postgres-values.yaml",
            "Helmsman/dsf/mosip-platform-java21/external-dsf.yaml",
            "terraform/implementations/aws/infra/profiles/mosip/aws.tfvars",
            "terraform/implementations/aws/observ-infra/aws.tfvars",
            "terraform/implementations/aws/base-infra/main.tf",
        ],
        "k8s-infra": [
            "storage-class/nfs/install-nfs-server.sh",
            "storage-class/nfs/install-nfs-csi.sh",
            "storage-class/nfs/values.yaml",
        ],
    }
    sources, contents = [], {}
    for name, repo, rev in [("infra", args.infra, INFRA), ("k8s-infra", args.k8s_infra, K8S)]:
        for path in paths[name]:
            data = subprocess.check_output(["git", "show", f"{rev}:{path}"], cwd=repo)
            sources.append({"source": name, "revision": rev, "path": path, "sha256": hashlib.sha256(data).hexdigest()})
            contents[path] = data.decode()
    checks = {
        "postgres_on_nginx_host": 'NGINX_PRIVATE_IP' in contents[paths['infra'][6]],
        "postgres_data_separate_from_nfs": '"/srv/postgres"' in contents[paths['infra'][6]],
        "nfs_has_separate_ebs_mount": 'mkdir -p /srv/nfs' in contents[paths['infra'][2]],
        "postgres_major_15_port_5433": all(s in contents[paths['infra'][6]] for s in ['"15"', '"5433"']),
        "activemq_has_own_storageclass": 'nfs-csi-activemq' in contents[paths['infra'][8]],
        "nfs_v41_dynamic_subdirectories": all(s in contents[paths['k8s-infra'][2]] for s in ['nfsvers=4.1', 'pvc.metadata.namespace', 'reclaimPolicy: Delete']),
        "install_only_csi_requires_reconcile_adapter": 'helm install csi-driver-nfs' in contents[paths['k8s-infra'][1]],
        "global_postgres_tmp_paths_require_isolation": '/tmp/postgresql-secrets' in contents[paths['infra'][6]],
    }
    if not all(checks.values()):
        raise ValueError(f"Unexpected pinned source findings: {checks}")
    result = {
        "source_review_checks": checks, "sources": sources,
        "result": "source_findings_verified; runtime_unverified",
        "k8s_infra_tag_resolution": {"tag": "v1.2.1.3-rc.1", "commit": K8S, "status": "local_Git_object_resolution; complete_artifact_lock_pending_2.5"},
        "external_postgres_data_path": "/srv/postgres/postgresql/15/main",
        "nfs_data_path": "/srv/nfs/mosip/<environment-domain>",
        "activemq_data_path": "/srv/activemq",
        "source_reference_vm_counts": {"main_cluster": 8, "main_nginx_nfs_postgres_activemq": 1, "observ_cluster": 1, "observ_nginx_nfs": 1, "shared_access_host": "configurable; explicit example uses 1", "per_environment_total": 11, "standalone_with_one_access_host": 12},
        "cloud_deployment": False,
        "generator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"PASS: {len(sources)} pinned source fingerprints; {len(checks)} source findings; no runtime acceptance")


if __name__ == "__main__":
    main()

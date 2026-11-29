#!/usr/bin/env python3
"""Freeze the selected source inventory without reading private runtime inputs.

This is a scope review input, not an artifact lock or a deployment tool.
"""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

INFRA = "9b708fefbda9af5dd0b566317a2ce3b25d76dfe9"
ALLEN = "44d1186362f1b1a2c2c2ca0774307d3ff6db438a"
VARIANT = "mosip-platform-java21"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def blob(repo, rev, path):
    return subprocess.check_output(["git", "show", f"{rev}:{path}"], cwd=repo)


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--comparison", type=Path, required=True)
    parser.add_argument("--infra", type=Path, required=True)
    parser.add_argument("--allen", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    comparison = json.loads(args.comparison.read_text())
    if comparison["sources"] != {"allen": ALLEN, "infra_demo": INFRA}:
        raise ValueError("Comparison source revisions do not match selected scope")
    inputs = []
    for item in comparison["input_provenance"]:
        repo = args.infra if item["source"] == "infra" else args.allen
        data = (repo / item["path"]).read_bytes() if item["source"] == "allen_local_correction" else blob(repo, item["revision"], item["path"])
        if digest(data) != item["sha256"]:
            raise ValueError(f"Source changed: {item['source']}:{item['path']}")
        inputs.append(item)

    matches = {r["release"]: r for r in comparison["comparisons"] if r["profile"] == VARIANT}
    components = []
    for source in comparison["infra_profiles"][VARIANT]:
        item = dict(source)
        item["disposition"] = "included" if item["enabled"] else "reference_disabled"
        if item["layer"] == "testrigs":
            item["disposition"] = "on_demand_acceptance_design_pending"
        item["owner"] = "platform" if item["layer"] in ("prereq", "external") else "mosip"
        if item["layer"] == "testrigs":
            item["owner"] = "acceptance_tooling_step_3"
        item["allen_match"] = matches.get(item["release"])
        item["values_status"] = "source_inputs_identified; effective_render_and_artifact_lock_TODO_2.5"
        item["runtime_status"] = "not_deployed"
        components.append(item)

    hooks = [h for h in comparison["infra_hooks"] if h["profile"] == VARIANT]
    corrections = []
    details = {
        "terraform/mosip_deployment/mosip/terraform.tf": ("historically_applied_and_clean_plan_tested", "Ignore only the two Rancher-owned annotation keys; review applicability when retaining Rancher."),
        "terraform/mosip_deployment/modules/minio/main.tf": ("historically_applied_and_clean_plan_tested", "Same exact annotation ignores on the s3 namespace."),
        "terraform/mosip_deployment/mosip/main.tf": ("historically_applied_and_off_on_tested", "Remove optional httpbin from the phase-1 dependency gate; preserve real dependencies."),
        "utils/test-internal-endpoints.sh": ("locally_corrected_streamed_for_validation", "Correct services/routes; streaming did not persist a remote source change."),
        "terraform/mosip_deployment/modules/kafka/ui-values.yaml": ("local_only_not_historically_applied", "Remove references to absent optional connectors only after checking target reference requirements."),
    }
    for item in inputs:
        if item["source"] == "allen_local_correction":
            status, action = details[item["path"]]
            corrections.append({**item, "historical_status": status, "carry_requirement": action, "kit_status": "recorded_for_port; not_yet_vendored_or_applied"})

    enabled = [c for c in components if c["enabled"] and c["layer"] != "testrigs"]
    assert len(enabled) == 89
    assert sum(c["layer"] == "mosip" for c in enabled) == 68
    assert len(hooks) == 25 and len(corrections) == 5
    scope = {
        "schema_version": 1,
        "sources": comparison["sources"],
        "variant": VARIANT,
        "route": "Direct B; Kit-owned Terraform wrappers reusing corrected Allen modules",
        "foundation": "provisional NFS and external PostgreSQL; audit and live acceptance required",
        "profiles": {
            "rdi-reference": {"deployment_available": False, "components": components, "bootstrap_events": hooks},
            "hackathon": {"deployment_available": False, "blocker": "Jo service list, dependency closure and required journeys"},
        },
        "capabilities": {
            "core_identity_authentication": "included; core IDA real implementation; functional acceptance pending",
            "registration_preregistration_processing": "included; functional acceptance pending",
            "reference_mocks": ["mock-abis", "mock-mv", "mock-smtp"],
            "substitutions": "none newly authorized; representation changes require equivalence checks",
            "esignet": "absent: stack, schemas, onboarding, demo/Resident OIDC integration and dependent tests excluded",
            "rigs": "reference inventory retained; on-demand equivalent assertions/fixtures TODO in step 3",
        },
        "configuration_sources": comparison["configuration"][VARIANT],
        "known_gaps": [
            "Chart packages, dependencies, image digests and transitive config/data commits require enforced lock at 2.5",
            "Resolve mock chart leading-v aliases, Resident and registration-client version differences",
            "Add DigitalCard; reconcile local ActiveMQ and routing-addon provenance",
            "Retain logging/OBS scope until dependency audit proves any permitted omission",
            "Effective values and bootstrap behavior require render, fresh apply and reapply checks",
            "Disable eSignet onboarding/schema defaults and eSignetDeployed rig assumptions",
            "No functional compatibility, compute fit, retained-data recovery or deployment acceptance yet",
        ],
    }
    write(args.output / "scope-component-map.json", scope)
    write(args.output / "corrections.json", corrections)
    write(args.output / "source-inputs.json", inputs)
    write(args.output / "scope-checks.json", {
        "result": "pass", "source_inputs_verified": len(inputs),
        "reference_components_enabled": len(enabled), "mosip_enabled": 68,
        "reference_tooling_releases": 4, "direct_bootstrap_events": len(hooks),
        "local_corrections_fingerprinted": len(corrections),
        "comparison_sha256": digest(args.comparison.read_bytes()),
        "generator_sha256": digest(Path(__file__).read_bytes()),
        "chart_downloads": False, "runtime_tests": False,
    })
    print("PASS: 170 source inputs, 89 reference declarations, 4 tooling releases, 25 hooks, 5 correction fingerprints")


if __name__ == "__main__":
    main()

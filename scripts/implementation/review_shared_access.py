#!/usr/bin/env python3
"""Prepare a read-only, protected shared-access plan and sanitized approval record.

Never applies or takes an S3 lock. An approved apply must use the exact recorded
source/input/lock/plan hashes, obtain the shared operation guard and recheck state.
"""
import argparse
import hashlib
import json
import os
import subprocess
import uuid
from pathlib import Path



def vpn_document_problem(document, program):
    """Why the planned document is not exactly the VPN peer command carrying the committed program, or None."""
    if document.get("name") != "SandboxKit-VpnPeers" or document.get("document_type") != "Command":
        return "name or type"
    content = json.loads(document["content"])
    request = content.get("parameters", {}).get("Request", {})
    if set(content.get("parameters", {})) != {"Request"} or (request.get("allowedPattern"), request.get("maxChars")) != ("^[A-Za-z0-9+/=]+$", 4000):
        return "parameters"
    steps = content.get("mainSteps", [])
    if len(steps) != 1 or steps[0].get("action") != "aws:runShellScript":
        return "steps"
    expected = (["set -eu", "umask 077", "cat > /usr/local/sbin/kit-vpn-peers.new <<'KIT_VPN_PROGRAM'"] + program.split("\n") +
                ["KIT_VPN_PROGRAM", "chmod 700 /usr/local/sbin/kit-vpn-peers.new", "mv /usr/local/sbin/kit-vpn-peers.new /usr/local/sbin/kit-vpn-peers",
                 "/usr/local/sbin/kit-vpn-peers handle '{{ Request }}'"])
    return None if steps[0]["inputs"].get("runCommand") == expected else "commands differ from the committed program"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--expected-account", required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    kit = Path(__file__).resolve().parents[2]
    inputs = args.inputs.resolve()
    config = json.loads(inputs.read_text())
    if config["aws_profile"] != args.profile or config["account_id"] != args.expected_account:
        raise ValueError("Inputs do not match the explicitly selected profile/account")
    env = dict(os.environ)
    for key in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_DEFAULT_PROFILE"]:
        env.pop(key, None)
    identity = json.loads(subprocess.check_output(["aws", "sts", "get-caller-identity", "--profile", args.profile,
                                                  "--region", config["region"], "--output", "json"], env=env))
    if identity["Account"] != args.expected_account:
        raise ValueError("Caller account mismatch")
    run_id = uuid.uuid4().hex
    planfile = inputs.parent / f"shared-access-{run_id}.tfplan"
    logfile = inputs.parent / f"shared-access-{run_id}.log"
    checks, logs = [], []

    def run(command, expected=(0,)):
        result = subprocess.run(command, cwd=kit, env=env, text=True, capture_output=True)
        logs.append("$ " + " ".join(command) + "\n" + result.stdout + result.stderr)
        logfile.write_text("\n".join(logs))
        logfile.chmod(0o600)
        checks.append({"command": command, "exit_code": result.returncode, "pass": result.returncode in expected})
        if result.returncode not in expected:
            raise RuntimeError(f"Check failed; inspect protected log {logfile}")
        return result

    run(["terraform", "fmt", "-check", "-recursive", "terraform"])
    run(["terraform", "-chdir=terraform/layers/shared-base", "validate", "-no-color"])
    run(["terraform", "-chdir=terraform/layers/shared-base", "test", "-no-color"])
    run(["terraform", "-chdir=terraform/modules/shared-access", "test", "-no-color"])
    run(["terraform", "-chdir=terraform/layers/shared-base", "plan", "-input=false", "-lock=false", "-no-color",
         "-detailed-exitcode", f"-var-file={inputs}", f"-out={planfile}"], expected=(2,))
    planfile.chmod(0o600)
    plan = json.loads(run(["terraform", "-chdir=terraform/layers/shared-base", "show", "-json", str(planfile)]).stdout)
    # The private JSON plan goes into the private log, never the public record.
    resources = [r for r in plan["resource_changes"] if r["mode"] == "managed"]
    expected = {"aws_vpc": 1, "aws_internet_gateway": 1, "aws_subnet": 4, "aws_route_table": 2,
                "aws_route_table_association": 4, "aws_security_group": 1, "aws_iam_role": 1,
                "aws_iam_role_policy_attachment": 1, "aws_iam_instance_profile": 1, "aws_instance": 1, "aws_ssm_document": 1}
    actual = {kind: sum(r["type"] == kind for r in resources) for kind in {r["type"] for r in resources}}
    if actual != expected or any(r["change"]["actions"] != ["create"] for r in resources):
        raise ValueError("Unexpected resource inventory or non-create actions; manual review required")
    host = next(r["change"]["after"] for r in resources if r["type"] == "aws_instance")
    disk = host["root_block_device"][0]
    if (not disk["encrypted"] or disk["volume_type"] != "gp3" or disk["volume_size"] != config["shared_vms"]["wireguard"]["root_disk_gib"]
            or host["metadata_options"][0]["http_tokens"] != "required" or host.get("key_name") is not None
            or not host["associate_public_ip_address"] or host["credit_specification"][0]["cpu_credits"] != "standard"):
        raise ValueError("Unexpected host disk, credential, metadata or credit settings")
    expressions = next(r["expressions"] for r in plan["configuration"]["root_module"]["module_calls"]["access"]["module"]["resources"]
                       if r["address"] == "aws_instance.wireguard")
    if "key_name" in expressions:
        raise ValueError("Unexpected SSH key configuration; this adapter uses SSM management")
    sg = next(r["change"]["after"] for r in resources if r["type"] == "aws_security_group")
    ingress = sg["ingress"]
    if len(ingress) != 1 or any(ingress[0][key] != value for key, value in {
            "protocol": "udp", "from_port": config["access_configuration"]["udp_port"],
            "to_port": config["access_configuration"]["udp_port"], "cidr_blocks": ["0.0.0.0/0"]}.items()):
        raise ValueError("Unexpected public ingress")
    attachment = next(r["change"]["after"] for r in resources if r["type"] == "aws_iam_role_policy_attachment")
    if attachment["policy_arn"] != "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore":
        raise ValueError("Unexpected host management permissions")
    document = next(r["change"]["after"] for r in resources if r["type"] == "aws_ssm_document")
    problem = vpn_document_problem(document, (kit / "scripts/operations/vpn_gateway_peers.py").read_text())
    if problem:
        raise ValueError("Unexpected gateway command document: " + problem)
    template = kit / "terraform/modules/shared-access/wireguard-user-data.sh.tftpl"
    rendered = template.read_text()
    import ipaddress
    access = config["access_configuration"]
    network = ipaddress.ip_network(access["vpn_cidr"])
    variables = {**access, "server_ip": str(network[1]), "runner_ip": str(network[2])}
    for key, value in variables.items():
        rendered = rendered.replace("${" + key + "}", str(value))
    syntax = subprocess.run(["bash", "-n"], input=rendered, text=True, capture_output=True)
    if syntax.returncode or "${" in rendered or host["user_data"] != hashlib.sha1(rendered.encode()).hexdigest():
        raise ValueError("Rendered bootstrap syntax or Terraform user-data identity check failed")
    sources = [p for folder in [kit / "terraform/layers/shared-base", kit / "terraform/modules/shared-access"]
               for p in folder.rglob("*") if p.is_file() and ".terraform" not in p.parts]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({
        "status": "reviewed_plan_awaiting_user_billing_approval", "profile": args.profile, "account": args.expected_account,
        "region": config["region"], "checks": checks, "resource_counts": actual,
        "actions": {r["address"]: r["change"]["actions"] for r in resources},
        "vm_counts": {"existing": 0, "shared_to_create": 1, "per_environment_to_create": 0},
        "nat_gateways": 0, "elastic_ips": 0, "root_disk_gib": disk["volume_size"], "instance_type": host["instance_type"],
        "protected_plan": str(planfile), "plan_sha256": sha(planfile), "inputs_sha256": sha(inputs),
        "protected_log": str(logfile), "log_sha256": sha(logfile), "rendered_bootstrap_sha256": hashlib.sha256(rendered.encode()).hexdigest(),
        "sources": {str(p.relative_to(kit)): sha(p) for p in sorted(sources)},
        "reviewer_sha256": sha(Path(__file__)), "cloud_mutation": False, "state_lock_taken": False,
        "runtime_acceptance": "not tested; apply, bootstrap readiness, OIDC and WireGuard checks still pending",
    }, indent=2) + "\n")
    print(f"PASS: {len(resources)} create actions reviewed; 1 shared VM, 0 NAT gateways; awaiting billing approval")


if __name__ == "__main__":
    main()

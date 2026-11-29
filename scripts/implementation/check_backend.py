#!/usr/bin/env python3
"""Exercise S3 backend locks using synthetic terraform_data, never workload roots."""
import argparse
import hashlib
import json
import subprocess
import time
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "operations"))
from aws_session import add_auth_arguments, session


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ["account", "region", "bucket", "output"]:
        p.add_argument("--" + name, required=True)
    add_auth_arguments(p)
    p.add_argument("--state-prefix", default="checks/backend-locks")
    args = p.parse_args()
    kit = Path(__file__).resolve().parents[2]
    private = kit / "private/backend-checks"
    private.mkdir(parents=True, exist_ok=True, mode=0o700)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    if not args.state_prefix or any(part in ("", ".", "..") for part in args.state_prefix.split("/")):
        p.error("Use a nonempty relative state prefix without traversal")
    env, _ = session(args)
    checks = []
    logs = []

    def tf(name, *command):
        return subprocess.run(["terraform", f"-chdir={private / name}"] + list(command), env=env, text=True, capture_output=True)

    for name in ["aa", "bb"]:
        root = private / name
        root.mkdir(exist_ok=True, mode=0o700)
        (root / "main.tf").write_text('''terraform {
  required_version = "= 1.16.0"
  backend "s3" {}
}
resource "terraform_data" "lock_probe" {
  input = "S3 lock test only; no application data"
  provisioner "local-exec" {
    command = "python3 -c 'import time; time.sleep(15)'"
  }
}
''')
        config = root / "backend.hcl"
        config.write_text(f'''bucket = "{args.bucket}"
key = "{args.state_prefix}/{name}/terraform.tfstate"
region = "{args.region}"
allowed_account_ids = ["{args.account}"]
encrypt = true
use_lockfile = true
workspace_key_prefix = "{args.state_prefix}/unsupported-workspaces"
''')
        if args.profile:
            with config.open("a") as f:
                f.write(f"profile = {json.dumps(args.profile)}\n")
        config.chmod(0o600)
        result = tf(name, "init", "-input=false", "-reconfigure", f"-backend-config={config}", "-no-color")
        logs.append(result.stdout + result.stderr)
        if result.returncode:
            raise RuntimeError("Synthetic backend init failed")
        checks.append({"check": f"init_{name}", "pass": True, "exit_code": 0})

    apply_log = private / "apply.log"
    with apply_log.open("w") as stream:
        proc = subprocess.Popen(["terraform", f"-chdir={private / 'aa'}", "apply", "-input=false", "-auto-approve", "-no-color"], env=env, stdout=stream, stderr=stream)
        deadline = time.monotonic() + 30
        while "Executing:" not in apply_log.read_text():
            if proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("Synthetic apply did not enter lock-holding provisioner; inspect private log")
            time.sleep(0.1)
        contention = tf("aa", "plan", "-input=false", "-lock-timeout=1s", "-no-color")
        logs.append(contention.stdout + contention.stderr)
        checks.append({"check": "same_key_contention", "exit_code": contention.returncode,
                       "pass": contention.returncode == 1 and "Error acquiring the state lock" in contention.stderr})
        independent = tf("bb", "plan", "-input=false", "-lock-timeout=1s", "-no-color")
        logs.append(independent.stdout + independent.stderr)
        checks.append({"check": "different_key_independent", "exit_code": independent.returncode, "pass": independent.returncode == 0})
        proc.wait(timeout=40)
    checks.append({"check": "apply_releases_lock", "exit_code": proc.returncode, "pass": proc.returncode == 0})
    repeat = tf("aa", "plan", "-input=false", "-detailed-exitcode", "-no-color")
    logs.append(repeat.stdout + repeat.stderr)
    checks.append({"check": "normal_replan_clean", "exit_code": repeat.returncode, "pass": repeat.returncode == 0})
    cleanup = tf("aa", "destroy", "-input=false", "-auto-approve", "-no-color")
    logs.append(cleanup.stdout + cleanup.stderr)
    checks.append({"check": "synthetic_resource_cleanup", "exit_code": cleanup.returncode, "pass": cleanup.returncode == 0})
    # Logs may contain backend lock metadata: preserve only in the private directory.
    private_log = private / "checks.log"
    private_log.write_text("\n".join(logs) + apply_log.read_text())
    private_log.chmod(0o600)
    result = {"checks": checks, "all_passed": all(c["pass"] for c in checks),
              "profile": args.profile, "oidc_role_arn": args.oidc_role_arn, "account": args.account, "region": args.region,
              "private_log": str(private_log), "private_log_sha256": hashlib.sha256(private_log.read_bytes()).hexdigest(),
              "backend_state_keys": [f"s3://{args.bucket}/{args.state_prefix}/{name}/terraform.tfstate" for name in ["aa", "bb"]],
              "retention": "Versioned synthetic state history retained; terraform_data destroyed; no VMs/application resources created",
              "actual_github_runner_test": bool(args.oidc_role_arn)}
    (output / "backend-locks.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
    if not result["all_passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

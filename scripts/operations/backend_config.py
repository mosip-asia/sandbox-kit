#!/usr/bin/env python3
"""Write a private, identity-derived S3 backend configuration for local execution."""
import argparse
import json
import os
import re
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import operation_scope


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ["bucket", "account", "region", "profile", "identity", "output"]:
        p.add_argument("--" + name, required=True)
    p.add_argument("--layer", choices=["shared-base", "machines", "platform", "mosip"], required=True)
    args = p.parse_args()
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,38}[a-z0-9]", args.identity):
        p.error("Invalid environment/shared-base identity")
    if not re.fullmatch(r"[0-9]{12}", args.account):
        p.error("Invalid expected account")
    if args.layer != 'shared-base':
        scope = operation_scope(args.identity)
        if (args.account, args.region, args.bucket) != (scope['account'], scope['region'], scope['bucket']):
            p.error("Backend account, region or bucket differs from the registered environment")
    key = f"shared/{args.identity}/base/terraform.tfstate" if args.layer == "shared-base" else f"environments/{args.identity}/{args.layer}/terraform.tfstate"
    prefix = f"shared/{args.identity}/base" if args.layer == "shared-base" else f"environments/{args.identity}"
    values = {"bucket": args.bucket, "key": key, "region": args.region, "profile": args.profile,
              "allowed_account_ids": [args.account], "encrypt": True, "use_lockfile": True,
              "workspace_key_prefix": f"{prefix}/unsupported-workspaces"}
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Refuse overwrite and symlink traversal of the destination file.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as f:
        for name, value in values.items():
            f.write(f"{name} = {json.dumps(value)}\n")
    print(f"Private backend config written: {path}; layer={args.layer}; use_lockfile=true")


if __name__ == "__main__":
    main()

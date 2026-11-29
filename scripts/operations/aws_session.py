"""Explicit named-profile or verified GitHub OIDC AWS session selection."""
import json
import os
import subprocess


def add_auth_arguments(parser):
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--profile")
    group.add_argument("--oidc-role-arn")


def session(args):
    env = dict(os.environ)
    if env.get("TF_WORKSPACE", "default") != "default":
        raise ValueError("Named Terraform workspaces are unsupported; identity selects state")
    base = ["aws", "--region", args.region, "--no-cli-pager"]
    if args.profile:
        for key in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"]:
            env.pop(key, None)
        env["AWS_PROFILE"] = args.profile
        env["AWS_DEFAULT_PROFILE"] = args.profile
        base.extend(["--profile", args.profile])
    else:
        if env.get("GITHUB_ACTIONS") != "true" or not args.oidc_role_arn.startswith(f"arn:aws:iam::{args.account}:role/"):
            raise ValueError("OIDC mode requires a GitHub runner and an explicit role in the expected account")
        for key in ["AWS_PROFILE", "AWS_DEFAULT_PROFILE"]:
            env.pop(key, None)
    identity = json.loads(subprocess.check_output(base + ["sts", "get-caller-identity", "--output", "json"], env=env))
    if identity["Account"] != args.account:
        raise ValueError("AWS account mismatch; no operation attempted")
    if args.oidc_role_arn:
        role_name = args.oidc_role_arn.rsplit("/", 1)[1]
        if not identity["Arn"].startswith(f"arn:aws:sts::{args.account}:assumed-role/{role_name}/"):
            raise ValueError("Unexpected assumed role")
    return env, base

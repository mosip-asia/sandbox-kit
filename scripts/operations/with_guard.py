#!/usr/bin/env python3
"""Run one local operation under an atomic S3 environment/shared-base guard.

Uses an explicit named profile or a verified GitHub OIDC role/account. The OIDC
path requires runner validation. Abandoned guards require reconciliation, never TTL
deletion or automatic lock stealing.
"""
import argparse
import json
import os
import re
import signal
import subprocess
import tempfile
import uuid
from pathlib import Path
import sys
from aws_session import add_auth_arguments, session

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import identifiers, load, operation_scope, shared_identifiers



def terraform_who():
    """The `Who` Terraform records in a state lock: the OS user name and the host name, as Go reports them."""
    import pwd
    import socket
    return pwd.getpwuid(os.getuid()).pw_name + "@" + socket.gethostname()

def left_a_state_lock(aws, bucket, account, environment, who, folder):
    """Whether a Terraform state lock this holder's processes wrote is still there. Called only after a failed command. A lock without its guard has no provable owner
    and needs manual work, so the guard stays with it and the ordinary reconciliation can release both once the run has ended. Anything unreadable counts as yes."""
    from guard_check import keys_for
    for number, (_, key) in enumerate(keys_for(environment)[1:]):
        listed = aws("s3api", "list-objects-v2", "--bucket", bucket, "--prefix", key, "--max-items", "5", "--expected-bucket-owner", account, "--output", "json")
        if listed.returncode:
            return True
        try:
            if not any(row.get("Key") == key for row in json.loads(listed.stdout or "{}").get("Contents") or []):
                continue
            target = Path(folder) / ("lock-%d.json" % number)
            fetched = aws("s3api", "get-object", "--bucket", bucket, "--key", key, "--expected-bucket-owner", account, str(target))
            if fetched.returncode or json.loads(target.read_text()).get("Who") == who:
                return True
        except Exception:
            return True
    return False


def forwarder(holder):
    """A signal handler that asks the guarded command's process group to stop gracefully, once.

    GitHub cancels a step with SIGINT, then SIGTERM about 7.5 seconds later, then SIGKILL after 2.5 more. Terraform stops
    cleanly on the first interrupt (releasing its state lock) but a second one forces an immediate exit that can leave the
    state inconsistent, so exactly one SIGINT is forwarded. Python's default SIGTERM would end this wrapper at once, with
    no release of the guard and an orphaned child; here the wrapper keeps waiting for the child, so a clean stop releases
    the guard through the normal path."""
    def handle(signum, frame):
        child = holder.get('child')
        if holder.get('forwarded') or child is None or child.poll() is not None:
            return
        holder['forwarded'] = True
        try:
            os.killpg(child.pid, signal.SIGINT)
        except ProcessLookupError:
            pass
    return handle


def main():
    p = argparse.ArgumentParser(description=__doc__)
    add_auth_arguments(p)
    p.add_argument("--account", required=True)
    p.add_argument("--region", required=True)
    p.add_argument("--bucket", required=True)
    p.add_argument("--scope", choices=["environment", "shared"], required=True)
    p.add_argument("--identity", required=True)
    p.add_argument("command", nargs=argparse.REMAINDER)
    args = p.parse_args()
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,38}[a-z0-9]", args.identity):
        p.error("Invalid environment/shared-base identity")
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        p.error("Supply the guarded command after --")
    if args.scope == "environment":
        try:
            scope = operation_scope(args.identity)
        except ValueError as error:
            p.error(str(error))
        if (args.account, args.region, args.bucket) != (scope['account'], scope['region'], scope['bucket']):
            p.error("Environment requires its registered account, region and lifecycle lock bucket")
        if args.oidc_role_arn and args.oidc_role_arn != scope['role_arn']:
            p.error("OIDC role differs from the registered environment role")
        key = identifiers(args.identity)['guard_key']
    else:
        config = load()
        if args.identity != config['shared_base']['id']:
            p.error("Shared guard requires the registered shared base identity")
        if (args.account, args.region, args.bucket) != (config['aws']['account_id'], config['aws']['region'], config['aws']['state_bucket']):
            p.error("Shared base requires its registered account, region and lock bucket")
        key = shared_identifiers(config)['guard_key']
    env, base = session(args)

    def aws(*parts):
        return subprocess.run(base + list(parts), env=env, capture_output=True, text=True)

    token = str(uuid.uuid4())
    with tempfile.TemporaryDirectory(prefix="sandboxkit-guard-") as folder:
        body = Path(folder) / "owner.json"
        # The run identity lets a later run of the same job prove who left a guard behind.
        body.write_text(json.dumps({"owner": token, "pid": os.getpid(), "run_id": os.environ.get("GITHUB_RUN_ID"),
                                    "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
                                    "repository": os.environ.get("GITHUB_REPOSITORY"),
                                    # Terraform writes this string as `Who` in every lock it takes. It names a user and a
                                    # host, not a process: it is one part of the proof, never the whole of it.
                                    "terraform_who": terraform_who(),
                                    # The hosted runner that wrote this guard; the jobs API names the same runner, which
                                    # maps the guard to exactly one job of the run.
                                    "runner_name": os.environ.get("RUNNER_NAME")}))
        body.chmod(0o600)
        lock = aws("s3api", "put-object", "--bucket", args.bucket, "--key", key,
                   "--body", str(body), "--if-none-match", "*", "--expected-bucket-owner", args.account,
                   "--server-side-encryption", "AES256", "--output", "json")
    if lock.returncode:
        if "PreconditionFailed" in lock.stderr or "ConditionalRequestConflict" in lock.stderr:
            print("Operation guard occupied; no command started")
            return 75
        raise RuntimeError("Guard acquisition failed; no command started: " + lock.stderr)
    etag = json.loads(lock.stdout)["ETag"]
    child = None
    allow_release = True
    failed = True
    holder = {}
    handler = forwarder(holder)
    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, handler)

    def descendants_remain():
        if child is None:
            return False
        try:
            os.killpg(child.pid, 0)
            return True
        except ProcessLookupError:
            return False

    try:
        print(f"Guard acquired: {args.scope}/{args.identity}", flush=True)
        child_env = dict(env, KIT_OPERATION_GUARD=f"{args.scope}/{args.identity}",
                         KIT_OPERATION_LOCK=json.dumps({"bucket": args.bucket, "key": key,
                             "etag": etag, "account": args.account, "region": args.region}))
        child = subprocess.Popen(command, env=child_env, start_new_session=True)
        holder['child'] = child
        result = child.wait()
        failed = result != 0
        if descendants_remain():
            allow_release = False
            raise RuntimeError("Command left running descendants; guard retained for reconciliation")
    except BaseException:
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGTERM)
            try:
                child.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
        if descendants_remain():
            allow_release = False
        raise
    finally:
        if allow_release and failed and args.scope == "environment":
            with tempfile.TemporaryDirectory(prefix="sandboxkit-guard-lock-") as folder:
                if left_a_state_lock(aws, args.bucket, args.account, args.identity, terraform_who(), folder):
                    allow_release = False
                    print("A Terraform state lock of this operation remains or could not be ruled out", flush=True)
        if allow_release:
            release = aws("s3api", "delete-object", "--bucket", args.bucket, "--key", key,
                          "--if-match", etag, "--expected-bucket-owner", args.account)
            if release.returncode:
                raise RuntimeError("Guard release failed; retain for operator reconciliation: " + release.stderr)
            print(f"Guard released: {args.scope}/{args.identity}", flush=True)
        else:
            print("Guard retained: reconcile running processes before releasing it", flush=True)
    return result


if __name__ == "__main__":
    raise SystemExit(main())

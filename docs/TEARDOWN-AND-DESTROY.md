# Teardown and destroy

**Spin up a complete sandbox when you need it. Take it all down when you don't.**

A sandbox should never become a forgotten bill. Sandbox Kit gives you two clean ways out:

| | **Destroy** | **Remove the setup** |
| --- | --- | --- |
| What goes | One environment: its machines, disks, DNS records and public entry | Everything the one-time AWS setup created |
| What stays | The setup, ready for your next deploy | Only the items [listed below](#what-is-left-and-why) |
| Who | Anyone who can run your repository's workflows | An AWS administrator |
| How | One GitHub Actions run | One command on your computer |
| When | You are finished with this sandbox | You are finished with Sandbox Kit in this AWS account |

```mermaid
flowchart LR
    ENV["Running or paused environment"] --> DESTROY["Orchestrator: destroy"]
    DESTROY --> CHECK["Check run, ownership<br/>and VPN peers"]
    CHECK -->|"Keep using Sandbox Kit"| RETAIN["Shared setup and protected stores remain<br/>Some resources still incur charges"]
    CHECK -->|"Finished with Sandbox Kit"| ADMIN["AWS administrator: remove setup"]
    ADMIN --> REMOVED["Shared setup and protected stores removed<br/>KMS keys scheduled for deletion"]
    REMOVED --> LEFT["Review remaining DNS, GitHub<br/>and locally created items"]
```

## Why removal needs an AWS administrator

**Your pipeline can build and destroy sandboxes all day. It can never pull the ground from under itself.**

- **Least privilege by design.** Workflows sign in to AWS through short-lived GitHub sign-in, with roles limited to running your environments. No long-lived AWS keys are stored in GitHub.
- **A mistake stays small.** A wrong click, a bad merge or a compromised GitHub account can start workflows, but those roles cannot delete your account's foundations or the protected stores.
- **Records are protected.** Each environment's records and generated credentials sit in an encrypted store that refuses deletion in normal operation.
- **Ending it is a deliberate act.** Only a person with AWS administrator access, who sees the full list first and types the account ID, can remove the setup.

**Separation of duties:** workflows depend on the setup's roles, state storage and VPN. Remove that setup separately using your administrator session.

"Administrator" means an **AWS** identity that may delete IAM roles, KMS keys, S3 buckets and the network. A GitHub role, including repository admin or maintainer, does not grant this.

## Part 1: Destroy an environment

1. In GitHub, open **Actions > Sandbox Kit orchestrator > Run workflow**.
2. Choose `operation` = `destroy` and the `profile` (`rdi-reference` or `hackathon-small`).
3. Type the same profile in `confirm`, then run it.

This **permanently removes** the environment's resources and data.

When the run finishes, check:

| Check | How | Expected |
| --- | --- | --- |
| Run result | The destroy run | Teardown apply, inventory and release succeeded |
| Ownership | **Sandbox Kit orchestrator** with `operation` = `status` and the same `profile` | The run summary (**status summary**, at the bottom of the run page) shows `Deployment: released` and `Available next: start, deploy` |
| VPN peers | **Sandbox Kit personal VPN access** with `operation` = `list` and `environment` = the deployment name (the key under `environments` in your config, not the profile) | No peers for the environment; use `revoke-environment` if any remain |

If it fails part way, do not delete anything by hand: run `status`, fix the cause and run `destroy` again.

**Retained resources and gateway recovery**

- After release, `end_shared_gateway` stops the shared VPN gateway only when no environment or competing deploy needs it. Stop also requires its own attached Elastic IP.
- A gateway-stop failure makes the run red even if deployment teardown succeeded. Read `status` and the failed job. Use **Sandbox Kit shared VPN gateway control**, `action=stop`, to retry gateway cleanup after release.
- Early deploy failures attempt the same cleanup. A run cancelled before any job starts cannot do so; use the control workflow if the gateway remains running with nothing deployed.
- Gateway stop/start retains its disk, keys and Elastic IP. For `gateway_address_mismatch`, repair the shared-base setup before retrying. If the endpoint changes, update the runner secret and personal VPN settings.
- VPN operations need a running gateway. With no deployment, use the control workflow's `start` action if access is required; otherwise the next deploy starts it.
- NAT, its Elastic IP, storage and keys remain billed. Use Part 2 to remove the setup. Deploy refreshes only the peer-management document automatically; other shared-base changes need the [administrator setup procedure](SETUP-FROM-SCRATCH.md#32-shared-network-and-vpn-gateway).

## Part 2: Remove the setup

> **This cannot be undone.** It deletes the protected stores with all records, generated credentials and certificates, and the Terraform state. Copy anything you want to keep first.

### Before you start

- Every environment in the AWS account is destroyed (Part 1). Environments share the network and gateway.
- No workflow run is active or queued.
- On your computer: `python3`, the AWS CLI v2, and the GitHub CLI signed in (`gh auth status`) with access to your repository.
- An AWS CLI profile with administrator access to the account.
- A checkout of your repository whose `sandbox-kit.config.json` still lists the environments you set up. If you removed or renamed one, restore it first.

You do **not** need the local Terraform state files from the setup.

```mermaid
flowchart TD
    READY["All environments destroyed<br/>No active or queued workflow"] --> LIST["List removal candidates<br/>and check account"]
    LIST -->|"Blocked or error"| FIX["Resolve the reported issue"]
    FIX --> LIST
    LIST -->|"Ready"| REVIEW["Review list and apply<br/>Confirm account ID"]
    REVIEW -->|"Failure or interruption"| RETRY["Resolve issue and retry"]
    RETRY --> REVIEW
    REVIEW -->|"Pass"| CONFIRM["List again to confirm"]
    LIST -->|"Already removed"| TIDY["Remove runner VPN secret and tunnels<br/>Handle old local setup files"]
    CONFIRM --> TIDY
```

### Step 1: Go to your checkout and confirm the account

```bash
cd /path/to/your/sandbox-kit
aws sts get-caller-identity --profile <admin-profile>
```

The account shown must be the `aws.account_id` in `sandbox-kit.config.json`.

### Step 2: See what would be removed

```bash
python3 scripts/operations/remove_setup.py --profile <admin-profile>
```

This changes nothing. It prints the account, a `Will remove:` list, what it will not touch, and then one of:

| Last message | Meaning | What to do |
| --- | --- | --- |
| `Listing only; nothing was changed.` | Ready to remove | Read the list, then go to step 3 |
| `BLOCKED, nothing was changed:` | Something still uses the setup; each reason is listed | Fix the reasons (usually: run `destroy`, or wait for a run to finish) and repeat |
| `Nothing from the setup is left to remove.` | Already removed | Go to step 4 |
| `ERROR:` | A check could not be completed | Fix the cause (often the profile or `gh` sign-in) and repeat |

### Step 3: Remove

```bash
python3 scripts/operations/remove_setup.py --profile <admin-profile> --apply
```

It repeats the account and list, then asks you to type the account ID. Anything else cancels.

It removes items one at a time, starting each with `removing` and ending with `REMOVED` or `SCHEDULED`. Keep the terminal open; gateway removal and large stores can take time. The command reports progress.

| Result | Meaning |
| --- | --- |
| `PASS` | Nothing from the setup remains, apart from keys waiting to be deleted |
| `FAIL` | The failed item and its reason are shown; later items are `NOT ATTEMPTED`. Fix the cause and run the same command again |

If it is interrupted, run it again. It only works on what is still there.

### Step 4: Confirm and tidy up

1. Run the listing from step 2 again. Expect `Nothing from the setup is left to remove.`
2. Remove the VPN secret. It belongs to the deleted gateway:

   ```bash
   gh secret delete KIT_WIREGUARD_CONFIG -R <owner>/<repository>
   ```

   `gh secret list -R <owner>/<repository>` shows what else is there, such as CAPTCHA keys or your own certificate. These are values **you** supplied, and GitHub cannot show them again. Delete them only if you have another copy or will never set up again.
3. Remove the Sandbox Kit tunnel from each person's WireGuard app.
4. Your old setup files (state, plans and inputs, in `private/setup` or wherever you kept them) now describe resources that no longer exist. Move them elsewhere or delete them before setting up again; the setup guide refuses to overwrite them.

## What is left, and why

| Item | Why | If you want it gone |
| --- | --- | --- |
| Environment KMS keys | AWS never deletes a key at once. They are scheduled for deletion after 7 days | Nothing to do |
| Route 53 hosted zone and its delegation | You created them before the setup, and other things may use them | Delete them yourself in Route 53 and at the parent DNS |
| GitHub sign-in provider, only if other roles use it | Removing it would break those roles. The listing names them | Remove those roles first, then run again |
| GitHub repository, secrets and run history | Not part of AWS | Step 4, or repository settings |
| AWS billing history and CloudTrail events | Kept by AWS | Nothing to do |

Anything you created in the account by hand is also left alone.

## Setting up again

Follow [Setup from scratch](SETUP-FROM-SCRATCH.md) from the start, with these points in mind:

- Run `rm -rf terraform/layers/shared-base/.terraform` first. It remembers the deleted state bucket.
- The new gateway has a new address: update `access.private_probe_ip` and export the runner VPN secret again.
- Everyone registers their VPN device again.
- Certificates are requested again on the next deploy. Certificate authorities limit how often the same names can be issued, so avoid repeating this many times in a week.

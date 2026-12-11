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

There is also a practical reason: the workflows run *on* the setup (its roles, state storage and VPN), so they cannot cleanly remove it while using it. You created it once from your computer, and you remove it the same way.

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

**Billing does not stop completely.** When the destroy has released the last environment, its final job (`end_shared_gateway`) **stops the shared VPN gateway**, which ends its compute charge. It refuses, and leaves the gateway running, unless every registered environment is shown not deployed and the gateway has its own Elastic IP attached (a shared base made before that address existed gets it from the shared-base layer apply, which also changes the endpoint: export the runner VPN secret again; until then the stop is refused with `gateway_address_mismatch`, here and in the control workflow). If that job fails the run turns red on purpose: the environment is gone but the gateway is still billing, so run **Sandbox Kit shared VPN gateway control** with `action` = `stop` (a destroy run again would not reach the stop: the environment is already released). The stop leaves the gateway running while a deploy is queued, waiting, held behind another run or working, because a deploy starts it before it takes ownership of its environment. A deploy that ends before its chain has taken ownership of an environment (a failed document reconcile, TLS preparation or preflight, an approval that was refused, a cancellation) runs the same stop itself (`end_shared_gateway_release`); it leaves the gateway running, and stays green, if an environment is deployed or another deploy is under way. A run cancelled before any of its jobs started cannot do that: if the gateway is still running with nothing deployed, use the control workflow. The gateway's disk, keys, registered peers and its own Elastic IP stay, and the next deploy starts it again before anything needs the VPN. VPN `add`, `replace`, `list` and `revoke` need a running gateway: with none deployed they fail with `gateway_unreachable`, whose message says so (start it with the same control workflow, or deploy). The NAT gateway and its Elastic IP, storage and keys also stay so that the next deploy can start straight away; the NAT keeps billing until you remove it (see Part 2). To stop those too, continue with Part 2. They are also not refreshed by a deploy, except the gateway's `SandboxKit-VpnPeers` document, which Deploy and VPN `add`/`replace` keep in step with the Kit (see "What a deploy refreshes" in the setup guide, step 3.2).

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

It removes the items one at a time, starting each with `removing` and ending it with `REMOVED` or `SCHEDULED`. Keep the terminal open: deleting the gateways takes a few minutes, and large stores show a running count. In our rehearsal, with about 5,000 stored records, the whole removal took under five minutes.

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
| Two KMS keys, one per environment | AWS never deletes a key at once. They are scheduled for deletion after 7 days | Nothing to do |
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

# Set up Sandbox Kit from scratch (work in progress)

Goal: fork this repository, fill in **one config file**, do a one-time AWS setup, then deploy, use and destroy a MOSIP sandbox from the **GitHub Actions** tab.

`hackathon-small` and `rdi-reference` have each been deployed, verified and torn down in an existing account. The checks cover the documented journeys; broader application acceptance remains separate. eSignet is optional and off by default.

## The path at a glance

```mermaid
flowchart TD
    A["Fork the repository"] --> B["Gather account, domain,<br/>quota and permissions (1)"]
    B --> C["Edit sandbox-kit.config.json<br/>and push to main (2)"]
    C --> D["One-time setup on your computer:<br/>bootstrap, shared network,<br/>protected store (3)"]
    D --> E["Runner VPN secret (4)<br/>and certificates (5)"]
    E --> F["Orchestrator: deploy (6)"]
    F --> G["Connect and sign in (7)"]
    G --> H["Orchestrator: destroy (8)"]

    classDef you fill:#fff4e5,stroke:#d97706,color:#7c2d12
    classDef auto fill:#e8f1fd,stroke:#2563eb,color:#1e3a8a
    class A,B,C,D,E,G you
    class F,H auto
```

## 1. What you need

| # | You need | Notes |
| --- | --- | --- |
| 1 | An **AWS account** | Administrator access for the one-time setup (step 3). Workflows then use short-lived access through GitHub OIDC; no long-lived AWS keys are stored in GitHub. |
| 2 | **EC2 vCPU quota** | Running On-Demand Standard instances (quota code `L-1216C47A`). Every environment declared in the config is counted. The `rdi-reference` full size needs 82, the shared gateway 2, `hackathon-small` 10. |
| 3 | A **publicly delegated domain in Route 53** in the same account | Hosted zone ID and suffix. Check from outside AWS that `dig +short NS <suffix>` returns the zone's name servers before going on: certificates and browser access both depend on it. |
| 4 | A **GitHub repository** (your fork) with Actions enabled | See [Public or private](#public-or-private-repository). |
| 5 | **Write, Maintain or Admin** permission on it | Checked in every job. No user list is needed. |
| 6 | A computer with Git, Python 3, AWS CLI, GitHub CLI (`gh`), **Terraform 1.16.0** and OpenSSL 3 | Only for steps 3 and 4, and later to retrieve sign-ins. |

You do not prepare an SSH key, kubeconfig, passwords or review files: the workflows generate them.

## 2. Edit the config file

All settings live in [`sandbox-kit.config.json`](../sandbox-kit.config.json). It never holds a secret.

| Change | To |
| --- | --- |
| `aws.account_id`, `aws.region` | Your account and region. Outside `ap-south-1`, also set `compute.ami_id` (an image is regional). |
| `aws.profile` | **The name of your local AWS CLI administrator profile.** Set it explicitly so generated files and account checks use your intended account. |
| `aws.state_bucket` | If the file sets it, **delete the key** (the name is then derived from your account and region) or set your own globally unique bucket name: a value left from another account names that account's bucket. |
| `aws.store_reader_roles` | IAM role names in your account that may read generated sign-ins (for example your administrator role). Empty means nobody can retrieve them. |
| `github.repository` | `OWNER/REPO` of your fork. Runs are accepted only from `github.branch` (default `main`). |
| `github.authorized_actor_ids` | Usually omit. If present it only narrows who may operate; an empty list refuses everyone. |
| `dns.dns_suffix`, `dns.hosted_zone_id` | Your domain and zone. Each environment gets `<environment name>.<dns_suffix>`. |
| `capacity.vcpu_quota` | The quota you recorded. |
| `environments` | One entry per environment you will run. Remove ones you will not: they count against the quota. The name is lowercase letters, digits or hyphens, at least 2 and in practice at most 29 in `ap-south-1`: the config check accepts 40, but the protected store's bucket name (`sbk-chain-<name>-<account>-<region>`) may not exceed 63 characters. At most one environment has the `rdi-reference` profile. |
| `network`, `shared_base` | Usually unchanged. Change address ranges only if they clash with yours. |

The `rdi-reference` profile states its off settings: `"esignet": {"captcha": false}`, `"optional_groups": {"esignet": false}` and `"mosip_captcha": false`.

Check the file, then commit and push it to `main`:

```bash
python3 -c "import sys; sys.path.insert(0,'scripts/implementation'); import kit_machines as km; print(km.check() or 'config check: no problems')"
```

## 3. One-time AWS setup *(not rehearsed)*

Run these from a clean checkout of your fork. Keep generated files **outside the repository** or under `private/` (ignored by Git). Each Terraform root below with `backend "local"` writes a **local state file that is its only copy**: keep it safely.

In the commands, `P` is the **absolute** path of an existing private folder (`terraform -chdir` resolves relative paths inside the Terraform folder), for example `P="$PWD/private/setup"; mkdir -p "$P"`. `ENV` an environment name from your config, and `ACCOUNT`, `REGION`, `PROFILE` your values.

### 3.1 Bootstrap: state bucket, GitHub trust and roles

```bash
gh api repos/OWNER/REPO --jq '.owner.id, .id'        # numeric owner ID, then repository ID
python3 scripts/implementation/generate_private_inputs.py --output "$P/bootstrap.tfvars.json" \
  bootstrap --github-owner-id OWNER_ID --github-repository-id REPOSITORY_ID
terraform -chdir=terraform/bootstrap init
terraform -chdir=terraform/bootstrap plan -var-file="$P/bootstrap.tfvars.json" -out="$P/bootstrap.tfplan"
terraform -chdir=terraform/bootstrap apply "$P/bootstrap.tfplan"
```

Open the generated file and confirm `aws_profile` and `account_id` before planning. The plan only adds resources in an empty account. The roles trust only your repository and its configured branch.

### 3.2 Shared network and VPN gateway

The first shared-base apply uses the administrator session below. The operator role does not have the permissions needed for this initial setup.

```bash
python3 scripts/implementation/generate_private_inputs.py --output "$P/shared-base.tfvars.json" shared-base
python3 scripts/operations/backend_config.py --bucket STATE_BUCKET --account ACCOUNT --region REGION --profile PROFILE \
  --identity SHARED_BASE_ID --layer shared-base --output "$P/shared-backend.hcl"
terraform -chdir=terraform/layers/shared-base init -backend-config="$P/shared-backend.hcl"
terraform -chdir=terraform/layers/shared-base plan -var-file="$P/shared-base.tfvars.json" -out="$P/shared.tfplan"
terraform -chdir=terraform/layers/shared-base apply "$P/shared.tfplan"
terraform -chdir=terraform/layers/shared-base output -json > "$P/shared-handoff.json"
```

`STATE_BUCKET` is `bucket_name` in `bootstrap.tfvars.json`; `SHARED_BASE_ID` is `shared_base.id`. This creates the gateway, a NAT gateway and an Elastic IP, which are **billed from now until you remove them**.

### 3.3 Protected key and store, once per environment

```bash
cat > "$P/key.tfvars.json" <<EOF
{"config_path": "$PWD/sandbox-kit.config.json", "account_id": "ACCOUNT", "region": "REGION", "aws_profile": "PROFILE", "environment_id": "ENV"}
EOF
terraform -chdir=terraform/chain-protected-key init
terraform -chdir=terraform/chain-protected-key apply -state="$P/key-ENV.tfstate" -var-file="$P/key.tfvars.json"
```

Then the store, with the key's output `kms_key_arn` and the bucket name `sbk-chain-ENV-ACCOUNT-REGION`:

```bash
python3 - "$P" <<'EOF'
import json,sys; p=sys.argv[1]; d=json.load(open(p+'/key.tfvars.json'))
d.update(bucket_name='sbk-chain-%s-%s-%s'%(d['environment_id'],d['account_id'],d['region']), kms_key_arn='KMS_KEY_ARN')
json.dump(d,open(p+'/store.tfvars.json','w'))
EOF
terraform -chdir=terraform/chain-protected-store init
terraform -chdir=terraform/chain-protected-store apply -state="$P/store-ENV.tfstate" -var-file="$P/store.tfvars.json"
```

The store's policy **retains objects** by denying deletion; plan for their retention when retiring the store.

### 3.4 Second bootstrap pass: deployment permissions

This pass grants the environment role the permissions needed to create machines. Use `vpc_id` and the first entry of `private_subnet_ids` (key `"0"`) from `shared-handoff.json`, under `contract.value.resource_handoff`.

```bash
python3 scripts/implementation/generate_private_inputs.py --output "$P/bootstrap-permissions.tfvars.json" \
  bootstrap --github-owner-id OWNER_ID --github-repository-id REPOSITORY_ID --vpc-id VPC_ID --private-subnet-id SUBNET_ID
terraform -chdir=terraform/bootstrap plan -var-file="$P/bootstrap-permissions.tfvars.json" -out="$P/permissions.tfplan"
terraform -chdir=terraform/bootstrap apply "$P/permissions.tfplan"
```

## 4. Runner VPN secret *(not rehearsed in a new account)*

The workflows reach the private network with their own WireGuard peer. Export it from the gateway, store it as a secret, then delete the file.

```bash
python3 scripts/operations/export_wireguard_peer.py --profile PROFILE --account ACCOUNT --region REGION \
  --inputs "$P/shared-base.tfvars.json" --handoff "$P/shared-handoff.json" --output "$P/runner-peer.conf" --evidence "$P/runner-peer-evidence.json"
gh secret set KIT_WIREGUARD_CONFIG -R OWNER/REPO < "$P/runner-peer.conf"
rm "$P/runner-peer.conf"
```

Never give this peer to a person. People register their own ([step 7](#7-connect-and-sign-in)).

| Secret | When it is needed |
| --- | --- |
| `KIT_WIREGUARD_CONFIG` | Always. |
| `KIT_TLS_MAIN_CERT`, `KIT_TLS_MAIN_KEY` | Optional supplied wildcard certificate and key (step 5). |
| `ESIGNET_CAPTCHA_SITE_KEY`, `ESIGNET_CAPTCHA_SECRET_KEY` | For eSignet CAPTCHA or `optional_groups.esignet`. Retained `deploy` currently supports configurations with eSignet off. |
| `MOSIP_CAPTCHA_SITE_KEY`, `MOSIP_CAPTCHA_SECRET_KEY` | Only with `mosip_captcha` on. |

## 5. Certificates

This release prepares wildcard certificates during deploy before the infrastructure preflight. Earlier workflow versions may require a separate TLS issue workflow. The Route 53 zone must be publicly delegated. A valid existing certificate is reused; otherwise the preparation requests one. The certificate and key are stored in the protected store and are not printed. Certificate preparation runs during deployment; automatic renewal for a running deployment remains a future capability. To replace an expiring certificate through the current supported lifecycle, destroy the deployment and deploy again. For the automated DNS-issued path, a valid stored certificate is reused when it has more than 30 days remaining; otherwise a fresh one is issued and stored. Pausing alone keeps ownership and does not enable replacement.

To supply your own wildcard certificate instead, set both repository secrets `KIT_TLS_MAIN_CERT` and `KIT_TLS_MAIN_KEY` before deploy. The pair must cover the environment domain and its wildcard. It is validated and used for both RDI clusters. If neither is set, deploy uses DNS validation; a partial pair is refused. Plan supplied-certificate rotation for an idle environment.

## 6. Deploy and run the lifecycle

Open **Actions > Sandbox Kit orchestrator > Run workflow**. Choose an `operation` and a `profile` (`rdi-reference` or `hackathon-small`); for destroy, enter the selected profile in `confirm`. Each choice must match exactly one configured deployment. The workflow finds the current deployment automatically; no chain ID or diagnostic setting is needed.

| Operation | What it does |
| --- | --- |
| `status` | Reads the deployment: held or released, stages, recorded workload and headless-browser checks, locks, stored certificate expiry, and next operations. Safe at any time. |
| `deploy` | Builds, installs, verifies and runs the browser journey, then **keeps the environment running** (billed). A failure or a cancel before it is kept triggers teardown. If workload verification passes but the browser journey fails, deploy can retain the environment and reports the failed journey. A re-run of a deploy never tears down. |
| `pause` | Stops the hosts and keeps the disks. Disks, NAT and the gateway are still billed. |
| `resume` | Starts the hosts, verifies, and runs the journey. |
| `verify` | Checks a running deployment and runs the journey. |
| `destroy` | **Permanently removes** the environment's resources and data. Type the selected profile again in `confirm`. Allowed at any time, also after the deploy authorization (72 hours) has expired. |

Status reports the latest recorded checks for the current host state, not live application health. Certificate dates come from the protected store and may differ from the certificates currently served. Use the personal VPN `list` operation for peer expiry and the application-update `status` operation for register-id.

### Lifecycle state checks

Run `status` before choosing an operation. The workflow checks common invalid states before the reviewed work:

| Request | Current behavior |
|---|---|
| Pause already stopped hosts | Refused before review when all hosts are already stopped. |
| Resume already running hosts | Refused before review when all hosts are already running. If a previous resume was interrupted after starting them, run `verify`. |
| Pause, resume or verify after teardown has started applying, or after release | Refused by the lifecycle check. Destroy can be used to finish a partial teardown. |
| Verify while hosts are paused or not all running | Refused; resume the hosts first. |
| Lifecycle operation while another lifecycle operation runs | The workflow concurrency group can queue the request; it does not necessarily fail immediately. Other active runs or guards can also cause refusal. |
| App check or update during deployment or another app update | Refused by its precheck; if the run list cannot be checked, it fails closed with a generic retry message. |
| App check or update while paused or hosts are not all running | Refused before connecting. Update and rollback use the environment guard against concurrent lifecycle mutations. |
| VPN add or replace while paused | Allowed if the web hosts still exist; the VPN peer can be registered, but the sites remain unavailable until resume. |
| VPN add or replace during teardown or after destroy | A lifecycle-run precheck refuses add and replace while teardown is running. After destroy, missing web hosts cause refusal. List and revoke use the gateway independently. |

A full `rdi-reference` deploy takes about seven hours; its MOSIP install alone can take close to three. Do not push to `main` while a run is in progress.

If a run will not start, read the preflight summary of the run: it names each missing prerequisite. Also check **Settings > Billing and plans** for Actions usage on a private repository.

## 7. Connect and sign in

See [Using your sandbox](USING-YOUR-SANDBOX.md): register your own device with the **Sandbox Kit personal VPN access** workflow, add the returned settings to your tunnel by hand, and retrieve operator sign-ins from the protected store.

## 8. Destroy and check

After `destroy`, check each item separately.

| Check | How | Expected |
| --- | --- | --- |
| Run result | The destroy run | Teardown apply, inventory and release succeeded |
| Resources | The destroy run’s inventory job and record, plus your own AWS check by the `KitEnvironment` tag | Nothing owned by the environment |
| Ownership | `status` | `released`, next `deploy` |
| Guard and state locks | `status`, or the local read-only `guard_check.py` | All absent |
| VPN peers | **Sandbox Kit personal VPN access**, `list` | None for the environment. Destroy removes them as far as it can; use `revoke-environment` if any remain |

If a destroy fails part way, do not delete resources, state or locks by hand: run `status`, fix the cause and run `destroy` again.

**What stays, and keeps costing:** the shared gateway, its disk, the NAT gateway and Elastic IP, the state bucket, and each protected store with its key. Removing the account-level setup is not covered or rehearsed.

## Public or private repository

| | Private repository | Public repository |
| --- | --- | --- |
| Who can read run logs, summaries and artifacts | Your collaborators | Everyone |
| What failure output shows | Recognised error lines, with secrets masked by pattern | Known facts only; no text is copied from logs. The masked full text is retained privately: in the protected store, or for the reference stage workflow under `runs/` in the state bucket, where not every file is masked |
| Unmasked diagnostics | Allowed (below) | Refused |
| Cost | Actions minutes are metered | |

Public run logs can show account, resource and host identifiers, and some script output still needs a complete sensitive-data audit. Enable secret scanning, push protection, branch protection for `main` and approval for outside contributors' workflow runs before the first run.

## Unmasked diagnostic logging (private forks only)

`allow_sensitive_debug_logs` is `false` by default. `true` turns off the kit's masking of diagnostic output, so run logs can contain **passwords, tokens, keys and kubeconfig contents** in clear text. Use it only to debug a failure you cannot otherwise explain.

- Honoured **only in a private repository** (or on your own computer); otherwise deployment is refused and diagnostics stay masked.
- GitHub still hides registered secrets, but not values derived from them.
- **Making a private repository public also publishes every past run log.** Delete runs made with this setting before changing visibility.
- Turn it back to `false` as soon as you have what you need.

## Planned improvements

Not built yet: running the one-time setup (step 3) from a GitHub workflow, with the runner's VPN peer generated by the workflow instead of on your computer.

## Things to know

- **Cost.** A running sandbox bills EC2, disks and NAT per hour. Destroy when you finish.
- **What the checks prove.** Workload verification checks presence and readiness; the browser journey signs in to Keycloak and, where the profile deploys the portals (`rdi-reference`, or the portals group on), loads the Admin and pre-registration pages. Neither proves MOSIP portal sign-in or a complete registration.
- **Pinned versions.** Source and chart versions are pinned in `upstream-lock.json`. Do not change a pin without a compatibility review.
- **Register-id updates.** The application-update workflow supports register-id on a retained, running RDI deployment. Run it when lifecycle and application operations are idle. App sessions and drafts use in-memory storage and can be lost on restart. Health checks cover service readiness; identity creation and face authentication need their own checks. Hackathon support is planned for a later validation.
- **Never commit** secrets, Terraform state, keys, kubeconfigs or VPN files.

## Local offline tests

After the repository has an initial commit, run `python3 scripts/implementation/run_synthetic_tests.py`. It copies the checkout to a temporary directory, excludes private inputs, and uses a synthetic account and domain only in that copy. It does not change your configuration. Tests requiring private inputs or a local chart cache can be skipped; CI fetches the locked public charts for broader coverage.

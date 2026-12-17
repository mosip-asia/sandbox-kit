# Set up Sandbox Kit from scratch

Goal: make your own copy of this repository, fill in **one config file**, do a one-time AWS setup, then deploy, use and destroy a MOSIP sandbox from the **GitHub Actions** tab.

eSignet is optional and off by default.

## The path at a glance

```mermaid
flowchart TD
    A["Use this template:<br/>create a private repository"] --> B["Gather account, domain,<br/>quota and permissions (1)"]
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
| 4 | Your own **GitHub repository** with Actions enabled | On this repository's page, choose **Use this template > Create a new repository** and select **Private**. See [Public or private](#public-or-private-repository). |
| 5 | **Write, Maintain or Admin** permission on it | Checked in every job. No user list is needed. |
| 6 | A computer with Git, Python 3, AWS CLI, GitHub CLI (`gh`), **Terraform 1.16.0** and OpenSSL 3 | Only for steps 3 and 4, and later to retrieve sign-ins. |

You do not prepare an SSH key, kubeconfig, passwords or review files: the workflows generate them.

### Prepare and delegate the DNS suffix

#### 1. Choose a suffix and hosted zone

- Choose a full DNS suffix under a domain you can administer. For example, `sandbox.example.org` is a suffix under the parent domain `example.org`.
- In the target AWS account, open **Route 53 > Hosted zones**. Create a **public hosted zone** for the suffix, or select an existing public zone for it. Creating a hosted zone incurs AWS charges.
- Open the zone and record its **hosted zone ID** and four **name servers**. You will use the ID in the config and the name servers for delegation.

#### 2. Delegate the suffix

Creating a hosted zone does not by itself make it reachable through public DNS. The parent domain must delegate the suffix to the four name servers assigned to the new zone.

- If you do not manage the parent DNS, give its administrator the suffix and all four name servers, and ask them to add an **NS record** for the suffix.
- If you manage the authoritative parent zone in Route 53, open that parent zone, choose **Create record**, select **NS**, and enter the child suffix and its four name servers. See AWS's [subdomain delegation instructions](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-routing-traffic-for-subdomains.html).
- If the parent uses another DNS provider, add the NS record in that provider's DNS console. Check the parent domain's public NS records to find its authoritative provider; an AWS hosted zone is not necessarily authoritative.

Add the record to the **parent** zone, not the child zone or a sibling zone. Do not replace the parent domain's own name servers or change another sandbox's records.

#### 3. Check public DNS

After the record is added, query your suffix from a computer outside AWS. For example:

```bash
dig +short NS sandbox.example.org
```

Replace the example suffix with your own.

Compare the returned names with the four name servers shown for your Route 53 hosted zone. Wait for the delegation to appear and all four names to match before continuing. DNS changes may take time to propagate.

#### 4. Enter the DNS values in the config

In the next section, [2. Edit the config file](#2-edit-the-config-file), set `dns.dns_suffix` to your full suffix and `dns.hosted_zone_id` to the hosted zone ID you recorded above. Sandbox Kit uses these values to create the deployment's DNS records.

## 2. Edit the config file

The one-time setup connects your repository to AWS and creates shared infrastructure and protected storage for the workflows:

```mermaid
flowchart LR
    CONFIG["Config file<br/>Account, DNS and environments"]
    REPO["GitHub workflows"]
    TRUST["AWS trust and roles<br/>Scoped workflow access"]
    NETWORK["Shared network and VPN gateway<br/>Connectivity for deployments"]
    STATE["Terraform state bucket<br/>Infrastructure state"]
    STORE["Protected key and store<br/>Records and credentials per environment"]
    DEPLOY["Sandbox deployment"]

    CONFIG --> REPO
    REPO -->|"Authenticate"| TRUST
    TRUST --> DEPLOY
    STATE --> DEPLOY
    NETWORK --> DEPLOY
    STORE --> DEPLOY
    NETWORK -.->|"Gateway address added to config"| CONFIG
```

All settings live in [`sandbox-kit.config.json`](../sandbox-kit.config.json). It never holds a secret.

The **deployment name**, also called the environment ID, identifies a particular sandbox. You choose it as the key under `environments` in the config. Sandbox Kit uses it in resource names and workflow records to identify and manage that deployment, and in site URLs as `<site>.<deployment-name>.<dns-suffix>`. For example, `sandboxkit` with the suffix `sandbox-a.example.org` gives `admin.sandboxkit.sandbox-a.example.org`. Enter the deployment name when registering personal VPN access or retrieving operator sign-ins; lifecycle operations select its profile and resolve the matching deployment from the config.

The examples below show one configuration. Obtain the values for your own account and repository before continuing; they do not come from the bootstrap in section 3.

| Config field | How to get or choose the value | Example / sample values |
| --- | --- | --- |
| `aws.account_id`, `aws.region` | Find the 12-digit account ID in the AWS console account menu, or run `aws sts get-caller-identity --profile <profile>`. Choose a region and verify its capacity. Outside `ap-south-1`, also set `compute.ami_id` to a reviewed compatible regional AMI. | `<account-id>`, `ap-south-1` |
| `aws.profile` | Configure a local AWS CLI administrator profile and verify its account with the identity command above. Set the profile name explicitly. See [AWS CLI named profiles](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html). | `sandbox-a` |
| `aws.state_bucket` | Delete an old account's value to derive a name from your account and region, or choose your own globally unique bucket name. Section 3.1 creates the bucket; the derived name's availability still needs checking. | Omitted; derived name: `mosip-sandbox-kit-tfstate-<account-id>-ap-south-1` |
| `aws.store_reader_roles` | Find the IAM role names in the IAM console or ask your AWS administrator which roles should be allowed to retrieve operator sign-ins. An empty list grants no role access. | `["OrganizationAccountAccessRole"]` |
| `github.repository` | Copy `OWNER/REPO` from your repository's GitHub URL. Runs are accepted only from `github.branch` (default `main`). | `mosip-asia/sandbox-kit` |
| `github.authorized_actor_ids` | Usually omit it and use repository permissions. To restrict operators further, obtain their numeric GitHub user IDs, for example with `gh api users/USERNAME --jq .id`. An empty list refuses everyone. | Omitted |
| `dns.dns_suffix`, `dns.hosted_zone_id` | Use the suffix and public hosted zone ID from [Prepare and delegate the DNS suffix](#prepare-and-delegate-the-dns-suffix). Verify public delegation before continuing. Each environment gets `<deployment-name>.<dns_suffix>`. | `sandbox.example.org`, `<hosted-zone-id>` |
| `capacity.vcpu_quota` | In the AWS console, select your region and open **Service Quotas > Amazon Elastic Compute Cloud (Amazon EC2)**. Find **Running On-Demand Standard instances**, code `L-1216C47A`, and record its applied quota. Also check existing usage and instance availability. | `256` |
| `environments` | Choose a deployment name, profile, size and options for each environment you will run. Remove entries you will not use: they count against the quota. Names use lowercase letters, digits and hyphens, at least 2 characters; in `ap-south-1`, use at most 29 so the protected-store bucket name fits. At most one entry has the `rdi-reference` profile. | `sandboxkit`: `rdi-reference`, `full`; `hackathon-small`: `hackathon`, `small` |
| `network`, `shared_base` | Compare the configured VPC CIDR with existing VPCs in the AWS VPC console, and compare VPC and VPN CIDRs with local networks and VPN routes; ask your network administrator if needed. Change ranges that clash. The shared base defines the gateway and its size. | VPC `10.0.0.0/16`, VPN `10.200.0.0/24`, shared-base ID `sandboxkit`; check for clashes before use. |

### VPN access duration

`access.personal_vpn_expiry_hours` sets how long a personal VPN registration lasts. **The maximum is 2160 hours (90 days)**; the minimum is 1. A larger value is refused by the config check, and a longer limit needs a code change.

To change it, edit the value in `sandbox-kit.config.json`, then commit and push to the configured branch (through a pull request if it is protected). The workflow has no duration field of its own. The gateway enforces the limit too, with the program it runs (`scripts/operations/vpn_gateway_peers.py`), which lives in the shared base's `SandboxKit-VpnPeers` document. Deploy, and the personal VPN workflow when you `add` or `replace` a peer, bring that one document up to this commit first (one reviewed in-place update, nothing else of the shared base), so a changed limit or program needs no manual step. If the update cannot be made, the run stops with `shared_base_stale` before any peer is registered; `list` and `revoke` are not held up. A registration also ends when its environment is destroyed, and needs new settings after a redeploy. The new value applies to registrations made with `add` or `replace` afterwards; existing ones keep their expiry. A longer duration also means a lost or shared device keeps access for longer unless it is revoked.

The `rdi-reference` profile states its off settings: `"esignet": {"captcha": false}`, `"optional_groups": {"esignet": false}` and `"mosip_captcha": false`.

Check the file now. After the shared gateway is created in section 3.2, you will update its address and commit the completed config:

```bash
python3 -c "import sys; sys.path.insert(0,'scripts/implementation'); import kit_machines as km; problems = km.check(); print(problems or 'config check: no problems'); sys.exit(bool(problems))"
```

## 3. One-time AWS setup

Run these from a clean checkout on the operator's local machine with an administrator AWS session. This one-time bootstrap creates the GitHub OIDC roles, state storage, protected store and shared network that the workflows need before they can operate; the current Kit does not yet provide a GitHub workflow to create those prerequisites. Keep generated files **outside the repository** or under `private/` (ignored by Git). Each Terraform root below with `backend "local"` writes a **local state file that is its only copy**: keep it safely.

Run the following commands on your computer from the **root of your own repository checkout**, the directory containing `sandbox-kit.config.json`. Replace the path in the first command with your checkout path. All commands in this section assume you stay in that directory and in the same terminal session.

```bash
cd /path/to/your/sandbox-kit
pwd
ls sandbox-kit.config.json
gh auth status
umask 077
P="$PWD/private/setup"
mkdir -p "$P"
```

`P` is the absolute path for private inputs, plans and local state. These files can contain sensitive infrastructure details. Keep the directory private and retain it securely for later maintenance. Do not repeat an initial apply with an empty state directory against existing resources. For an existing setup, locate and use its original checkout and state first.

Read the non-secret values from your config, then verify that the AWS identity is the intended account:

```bash
PROFILE=$(python3 -c "import json; print(json.load(open('sandbox-kit.config.json'))['aws']['profile'])")
ACCOUNT=$(python3 -c "import json; print(json.load(open('sandbox-kit.config.json'))['aws']['account_id'])")
REGION=$(python3 -c "import json; print(json.load(open('sandbox-kit.config.json'))['aws']['region'])")
REPO=$(python3 -c "import json; print(json.load(open('sandbox-kit.config.json'))['github']['repository'])")
SHARED_BASE_ID=$(python3 -c "import sys; sys.path.insert(0,'scripts/implementation'); import kit_environments as k; print(k.load()['shared_base']['id'])")
STATE_BUCKET=$(python3 -c "import sys; sys.path.insert(0,'scripts/implementation'); import kit_environments as k; print(k.load()['aws']['state_bucket'])")
printf 'Expected account: %s\nProfile: %s\nRegion: %s\nRepository: %s\n' "$ACCOUNT" "$PROFILE" "$REGION" "$REPO"
aws sts get-caller-identity --profile "$PROFILE"
```

Confirm the returned account matches the expected account before proceeding. Use your own profile and account values. Stop and resolve any command failure before continuing. The generator refuses to overwrite existing input files. Preserve existing files rather than deleting them to force a retry.

### 3.1 Bootstrap: state bucket, GitHub trust and roles

This creates the Terraform state bucket and the AWS roles that let your repository's workflows authenticate through GitHub OIDC. An administrator must create that initial trust before the workflows can use it.

```bash
OWNER_ID=$(gh api "repos/$REPO" --jq '.owner.id')
REPOSITORY_ID=$(gh api "repos/$REPO" --jq '.id')
printf 'Repository: %s\nOwner ID: %s\nRepository ID: %s\n' "$REPO" "$OWNER_ID" "$REPOSITORY_ID"
gh api "repos/$REPO/actions/oidc/customization/sub"
python3 scripts/implementation/generate_private_inputs.py --output "$P/bootstrap.tfvars.json" \
  bootstrap --github-owner-id "$OWNER_ID" --github-repository-id "$REPOSITORY_ID"
```

Open the generated input file and confirm `aws_profile`, `account_id`, repository and both numeric IDs. The OIDC output must report an immutable subject with a prefix matching `repo:OWNER@OWNER_ID/REPO@REPOSITORY_ID`; investigate a different subject before planning the trust policy. Then initialize and plan:

```bash
terraform -chdir=terraform/bootstrap init
terraform -chdir=terraform/bootstrap plan -state="$P/bootstrap.tfstate" -var-file="$P/bootstrap.tfvars.json" -out="$P/bootstrap.tfplan"
terraform -chdir=terraform/bootstrap show "$P/bootstrap.tfplan"
```

Review the saved plan, then apply it:

```bash
terraform -chdir=terraform/bootstrap apply -state="$P/bootstrap.tfstate" "$P/bootstrap.tfplan"
```

`OWNER/REPO` in a GitHub URL is a placeholder, not a literal repository name. For example, your copy might be `my-org/sandbox-kit`. If `gh api` returns 404, check the name, `gh auth status` and the authenticated account's access. In a fresh account the expected plan creates resources; investigate unexpected changes. The roles trust only your repository and its configured branch. Preserve `$P/bootstrap.tfstate` and its backups; the second pass uses the same state.

> **Which environments can be public.** Each environment that sets `"public_access": {"applications": ["register-id", "iam"]}` in `sandbox-kit.config.json` can publish its own entry. Both profiles may set it, so switching between them needs no commit. A run publishes only the environment it was started for. Still run one deployment at a time. The shipped file selects both.
>
> **The one-time bootstrap grants the permissions, not the workflows.** Each selecting environment gets its own policy, limited to its own load balancer and names. Without it, the preflight of `deploy`, `pause`, `resume` and `destroy` stops with `public_entry_permissions` failed (`PublicEntryPermissionsMissing`). To add public access to an environment after the bootstrap:
> 1. Set `public_access` on it in the config. Do not push yet.
> 2. Generate the bootstrap inputs again (with the live VPC and private subnet IDs from the account, as in step 3.4, not from an old setup folder) and plan against the **same bootstrap state**. Expect 3 IAM resources to add for the new environment: the policy `sandboxkit-public-entry-<environment>`, its attachment, and the inline policy `sandboxkit-public-entry-dns`. Investigate anything else.
> 3. Apply that plan while no workflow is running, then commit and push the config (through a pull request if the branch is protected) and run `deploy`.
>
> **Setup applied before 16 December 2026:** the same plan also replaces the old shared policy `sandboxkit-reference-public-entry`, its attachment and its DNS policy with the new ones (3 more to add, 3 to destroy). A published site stays up and its operations keep working before and after; do not run any while the apply is running.
>
> Never remove the selection from an environment whose entry is still published: `status`, `pause` and `destroy` could then no longer clean the entry up.

**Public access:** if an environment sets `public_access` (see [Using your sandbox](USING-YOUR-SANDBOX.md#public-access-selection)), it must be an `rdi-reference` or `hackathon` environment with `dns_records: true`. The input generator then adds the public-entry permissions to the bootstrap. These permissions include `route53:*` on all resources of the account, so use an account where that is acceptable.

### 3.2 Shared network and VPN gateway

This creates the shared network, gateway and outbound access that the sandbox and workflows need to reach private hosts. The first shared-base apply uses the administrator session because the operator role does not have the permissions needed for this initial setup.

```bash
python3 scripts/implementation/generate_private_inputs.py --output "$P/shared-base.tfvars.json" shared-base
python3 scripts/operations/backend_config.py --bucket "$STATE_BUCKET" --account "$ACCOUNT" --region "$REGION" --profile "$PROFILE" \
  --identity "$SHARED_BASE_ID" --layer shared-base --output "$P/shared-backend.hcl"
terraform -chdir=terraform/layers/shared-base init -backend-config="$P/shared-backend.hcl"
terraform -chdir=terraform/layers/shared-base plan -var-file="$P/shared-base.tfvars.json" -out="$P/shared.tfplan"
terraform -chdir=terraform/layers/shared-base show "$P/shared.tfplan"
```

Review the saved plan, then apply it and save the handoff:

```bash
terraform -chdir=terraform/layers/shared-base apply "$P/shared.tfplan"
terraform -chdir=terraform/layers/shared-base output -json > "$P/shared-handoff.json"
```

Review the plan before applying it. This creates the gateway, a NAT gateway and an Elastic IP, which are **billed from now until you remove them**. The shared-base Terraform state is in the S3 backend; keep the handoff private.

**What a deploy refreshes**

- The shared base outlives deployments. `destroy` retains its network, gateway, NAT and addresses; a deploy does not reapply the whole layer.
- Deploy and VPN `add`/`replace` reconcile only the existing `SandboxKit-VpnPeers` SSM document. The job checks the plan and applies it under the shared guard; other resource changes are refused.
- Gateway startup scripts, CIDRs, ports, sizing, security groups and NAT changes require an administrator to plan/apply this layer.
- The document job needs the bootstrap's `kit-shared-document` policy. If the document or shared-base state is missing, repair the administrator setup first.
- **Protect the configured branch:** the role trusts that repository/branch, and its document runs as root on the gateway. Require pull requests and forbid force pushes. In a team, require review. If you work alone, you cannot approve your own pull request, so require passing checks instead.
- Shared writes check the current branch head and use the shared guard. For `not_branch_head`, dispatch a new run from the current head. A commit can still land after the final check; the next deploy or peer registration reconciles the document again.

**Gateway lifecycle**

- Deploy starts the gateway before taking chain ownership. Destroy stops it after the last environment is released; early deploy failures also attempt gateway release.
- Stop is refused if an environment is deployed or unreadable, another deploy needs the gateway, or its own Elastic IP is not attached (`gateway_address_mismatch`). Use [Teardown and destroy](TEARDOWN-AND-DESTROY.md) for recovery.
- The bootstrap's `kit-shared-gateway` policy permits scoped gateway reads/start/stop. It does not permit termination, address replacement, network/NAT changes or IAM changes. See [runner permissions](RUNNER-AWS-ACCESS.md).
- The gateway retains its disk, keys and Elastic IP across stop/start. If its endpoint changes, re-export the runner secret and update personal VPN settings. NAT is separate and remains billed.
- A lost run can leave `guards/shared/<shared base id>.lock`. An administrator must confirm no active operation owns it before clearing that object. `list` and `revoke` use the installed document without reconciling it.

#### Set the gateway private address in the config

The gateway receives its private IP when AWS creates it. The workflows use this address to check VPN connectivity and restrict machine ingress to the gateway. An address from another account can cause deployment to fail.

1. From the repository root, compare the saved handoff with the live gateway. The command verifies the AWS account, running state, VPC, private IP and gateway identity tags. It prints the address only when they match:

   ```bash
   python3 - "$P/shared-handoff.json" "$PROFILE" "$REGION" "$ACCOUNT" "$SHARED_BASE_ID" <<'PYCODE'
   import json, subprocess, sys

   handoff = json.load(open(sys.argv[1]))['contract']['value']['resource_handoff']
   profile, region, account, base = sys.argv[2:]
   def aws(*args):
       return json.loads(subprocess.check_output(['aws', '--profile', profile, '--region', region, *args]))
   if aws('sts', 'get-caller-identity')['Account'] != account:
       raise SystemExit('AWS account does not match the config')
   host = handoff['wireguard_host']
   result = aws('ec2', 'describe-instances', '--instance-ids', host['instance_id'])
   instances = [instance for reservation in result['Reservations'] for instance in reservation['Instances']]
   if len(instances) != 1:
       raise SystemExit('Expected one gateway instance')
   instance = instances[0]
   tags = {tag['Key']: tag['Value'] for tag in instance.get('Tags', [])}
   if (instance['State']['Name'] != 'running' or instance['VpcId'] != handoff['vpc_id']
           or instance['PrivateIpAddress'] != host['private_ip']
           or tags.get('KitSharedBase') != base or tags.get('KitRole') != 'wireguard'):
       raise SystemExit('Live gateway does not match the saved handoff; investigate before continuing')
   print('Verified gateway private IP:', instance['PrivateIpAddress'])
   PYCODE
   ```

2. Set `access.private_probe_ip` in `sandbox-kit.config.json` to the verified address.
3. Run the config check below, then commit and push the completed config to the configured branch (through a pull request if it is protected) before starting a workflow. This checks the config, not VPN reachability:

   ```bash
   python3 -c "import sys; sys.path.insert(0,'scripts/implementation'); import kit_machines as km; problems = km.check(); print(problems or 'config check: no problems'); sys.exit(bool(problems))"
   ```

If a gateway is replaced after a sandbox is deployed, stop and review the recovery: existing machine ingress and the runner VPN secret may also need reconciliation and connectivity checks. Updating the config alone does not perform that recovery.

### 3.3 Protected key and store, once per environment

This creates encrypted, access-controlled storage for each environment's chain records and generated credentials. It must exist before the workflows can safely store or retrieve those records. Choose a deployment name from the `environments` keys in your config. Replace the example below with your own name. Run the whole subsection once for each configured environment, using a different `ENV` each time. Each environment has its own key, store, input files, plans and local state files.

```bash
ENV=sandboxkit
python3 - "$P" "$PWD/sandbox-kit.config.json" "$ACCOUNT" "$REGION" "$PROFILE" "$ENV" <<'PY'
import json, os, sys
p, config, account, region, profile, env = sys.argv[1:]
values = dict(config_path=config, account_id=account, region=region, aws_profile=profile, environment_id=env)
fd = os.open(os.path.join(p, 'key-' + env + '.tfvars.json'), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as f:
    json.dump(values, f)
PY
terraform -chdir=terraform/chain-protected-key init
terraform -chdir=terraform/chain-protected-key plan -state="$P/key-$ENV.tfstate" -var-file="$P/key-$ENV.tfvars.json" -out="$P/key-$ENV.tfplan"
terraform -chdir=terraform/chain-protected-key show "$P/key-$ENV.tfplan"
```

Review the saved key plan, then apply it:

```bash
terraform -chdir=terraform/chain-protected-key apply -state="$P/key-$ENV.tfstate" "$P/key-$ENV.tfplan"
```

Review the key-only plan before applying it. Then read that key's output and prepare the store. Its bucket name is derived as `sbk-chain-<environment>-<account>-<region>`:

```bash
KEY_ARN=$(terraform -chdir=terraform/chain-protected-key output -state="$P/key-$ENV.tfstate" -raw kms_key_arn)
python3 - "$P" "$ENV" "$KEY_ARN" <<'PY'
import json, os, sys
p, env, key_arn = sys.argv[1:]
with open(os.path.join(p, 'key-' + env + '.tfvars.json')) as f:
    values = json.load(f)
values.update(bucket_name='sbk-chain-%s-%s-%s' % (env, values['account_id'], values['region']), kms_key_arn=key_arn)
fd = os.open(os.path.join(p, 'store-' + env + '.tfvars.json'), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as f:
    json.dump(values, f)
PY
terraform -chdir=terraform/chain-protected-store init
terraform -chdir=terraform/chain-protected-store plan -state="$P/store-$ENV.tfstate" -var-file="$P/store-$ENV.tfvars.json" -out="$P/store-$ENV.tfplan"
terraform -chdir=terraform/chain-protected-store show "$P/store-$ENV.tfplan"
```

Review the saved store plan, then apply it:

```bash
terraform -chdir=terraform/chain-protected-store apply -state="$P/store-$ENV.tfstate" "$P/store-$ENV.tfplan"
```

Review the store plan before applying it. Preserve each environment's local key and store state and their backups. The store's policy **retains objects** by denying deletion; plan for their retention when retiring the store.

### 3.4 Second bootstrap pass: deployment permissions

This pass grants the environment roles permission to create machines in the specific VPC and subnet created in step 3.2. Those resource IDs did not exist for the first bootstrap pass, so the scoped permissions are added now. It uses `vpc_id` and the first entry of `private_subnet_ids` (key `"0"`) from the shared handoff, and the **same bootstrap state** used in section 3.1.

```bash
VPC_ID=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['contract']['value']['resource_handoff']['vpc_id'])" "$P/shared-handoff.json")
SUBNET_ID=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['contract']['value']['resource_handoff']['private_subnet_ids']['0'])" "$P/shared-handoff.json")
python3 scripts/implementation/generate_private_inputs.py --output "$P/bootstrap-permissions.tfvars.json" \
  bootstrap --github-owner-id "$OWNER_ID" --github-repository-id "$REPOSITORY_ID" --vpc-id "$VPC_ID" --private-subnet-id "$SUBNET_ID"
terraform -chdir=terraform/bootstrap plan -state="$P/bootstrap.tfstate" -var-file="$P/bootstrap-permissions.tfvars.json" -out="$P/permissions.tfplan"
terraform -chdir=terraform/bootstrap show "$P/permissions.tfplan"
```

Review the saved permissions plan, then apply it:

```bash
terraform -chdir=terraform/bootstrap apply -state="$P/bootstrap.tfstate" "$P/permissions.tfplan"
```

Review the plan before applying it. It adds the deployment permission policies. If an environment has `public_access` configured, it also **updates** that environment's public entry policy, adding one statement (`ModifyInterfaceInApprovedVpc`) limited to your VPC. Investigate any other change, and any deletion. Retain the updated bootstrap state and backups in `$P`.

## 4. Runner VPN secret

GitHub-hosted runners need a WireGuard connection to reach the sandbox's private hosts. The shared gateway created in section 3 has a dedicated runner peer. Export its configuration through an encrypted SSM envelope, then store it as a repository secret for the workflows. This step uses the same local checkout, terminal variables and private directory as section 3.

```mermaid
flowchart LR
    G["Shared WireGuard gateway"] -->|"Encrypted SSM export"| O["Operator's private temporary file"]
    O -->|"Set repository secret"| S["KIT_WIREGUARD_CONFIG"]
    S -->|"Available to workflow"| R["GitHub Actions runner"]
    R -->|"WireGuard tunnel"| G
    G --> H["Private sandbox hosts"]
```

Confirm `PROFILE`, `ACCOUNT`, `REGION`, `REPO` and `P` still refer to your intended account and repository. If you opened a new terminal, return to the repository root and set them again using section 3. The export refuses to overwrite an existing peer file. Updating an existing secret replaces it, so check that no workflows are using the old gateway first.

```bash
python3 scripts/operations/export_wireguard_peer.py --profile "$PROFILE" --account "$ACCOUNT" --region "$REGION" \
  --inputs "$P/shared-base.tfvars.json" --handoff "$P/shared-handoff.json" --output "$P/runner-peer.conf" --evidence "$P/runner-peer-evidence.json"
```

Only if the export succeeds, set the secret and remove the temporary file:

```bash
gh secret set KIT_WIREGUARD_CONFIG -R "$REPO" < "$P/runner-peer.conf" && rm "$P/runner-peer.conf"
```

The file is removed only after GitHub accepts the secret; if setting the secret fails, protect the file and resolve the failure before retrying. The evidence file records readiness checks and a digest, not the peer configuration. Setting the secret does not itself verify a workflow tunnel. Never give this peer to a person. People register their own ([step 7](#7-connect-and-sign-in)). If the gateway is ever re-created (see [Teardown and Destroy](TEARDOWN-AND-DESTROY.md)), its public address changes: export and update the runner secret again. A stop and start does not change it.

| Secret | When it is needed |
| --- | --- |
| `KIT_WIREGUARD_CONFIG` | Always. |
| `KIT_TLS_MAIN_CERT`, `KIT_TLS_MAIN_KEY` | Optional supplied wildcard certificate and key (step 5). |
| `ESIGNET_CAPTCHA_SITE_KEY`, `ESIGNET_CAPTCHA_SECRET_KEY` | For eSignet CAPTCHA or `optional_groups.esignet`. Retained `deploy` currently supports configurations with eSignet off. |
| `MOSIP_CAPTCHA_SITE_KEY`, `MOSIP_CAPTCHA_SECRET_KEY` | Only with `mosip_captcha` on. |
| `KIT_NODE_ALERT_WEBHOOK_URL` | Optional [node alerts](OBV-PLANE.md#node-alerts-to-slack-or-discord-optional) on `rdi-reference`. |

## 5. Certificates

### Why

An HTTPS certificate lets browsers verify the sandbox site's identity and encrypt their connection. The certificate must cover the deployment domain and its wildcard, for example `demo.sandbox.example.org` and `*.demo.sandbox.example.org`.

### How

**Automatic certificate:** Complete the public DNS delegation in section 1. During `deploy`, the workflow requests a certificate through DNS validation or reuses a valid stored certificate. No certificate command is needed before dispatch.

**Your own certificate:** If you prefer to supply a certificate, set both repository secrets from local files, replacing the example paths with your own. Run from the same terminal as section 3, where `REPO` names your repository:

```bash
gh secret set KIT_TLS_MAIN_CERT -R "$REPO" < /path/to/certificate-chain.pem
gh secret set KIT_TLS_MAIN_KEY -R "$REPO" < /path/to/private-key.pem
```

The pair must cover the deployment domain and wildcard. Keep the private key private; a partial pair is refused. The workflow validates the pair before use.

Automatic renewal while the sandbox is running is not currently supported. To replace an expiring certificate through the documented lifecycle, destroy the deployment and deploy again; plan this around the loss of deployment data.

## 6. Deploy and run the lifecycle

The orchestrator prepares the locked artifact cache before it generates credentials. You do not need to populate the cache separately.

Open **Actions > Sandbox Kit orchestrator > Run workflow**. Choose an `operation` and a `profile` (`rdi-reference` or `hackathon-small`); for destroy, enter the selected profile in `confirm`. Each choice must match exactly one configured deployment. The workflow finds the current deployment automatically; no chain ID or diagnostic setting is needed.

### Workflow inputs and the resulting deployment

The orchestrator selects a **profile**, not a deployment name. The deployment name is the key under `environments` in the config, and the workflow looks it up from the selected profile. For example, this excerpt declares a full RDI deployment named `sandboxkit`:

```json
{
  "dns": { "dns_suffix": "sandbox-a.example.org" },
  "environments": {
    "sandboxkit": { "profile": "rdi-reference", "size": "full" }
  }
}
```

This is an excerpt, not a complete config. With the other required settings in place, select `deploy` and `rdi-reference` in the orchestrator. It resolves `rdi-reference` to the deployment name `sandboxkit`, uses that name to identify the deployment and its resources, and combines it with the DNS suffix to form `sandboxkit.sandbox-a.example.org`. A site address is then, for example, `https://admin.sandboxkit.sandbox-a.example.org`. Each selectable profile must match exactly one configured deployment.

| Orchestrator input | What to enter | What it controls |
| --- | --- | --- |
| `operation` | For example, `deploy`, `status`, `verify`, `pause`, `resume` or `destroy`. | The lifecycle action on the deployment selected by the profile. |
| `profile` | `rdi-reference` for full RDI, or `hackathon-small` for the Hackathon profile. | Finds the matching deployment name and its settings in the config. It is not part of the URL unless you choose it as the deployment name. |
| `confirm` | For `destroy`, enter the selected profile exactly; otherwise leave blank. | Confirms which profile to destroy. |
| `chain_id` | Leave blank for normal lifecycle operations. | Identifies a chain for `cancel` or interrupted teardown. |
| `lifecycle_scope` | Keep the default `rehearsal-and-teardown`. | Selects the authorization scope used by start or deploy. |
| `diagnostic` | Keep `none` for normal use. | Selects a diagnostic path when specifically needed. |

After deployment, **Actions > Sandbox Kit personal VPN access** asks for the deployment name directly in its `environment` field. In the example, enter `sandboxkit`, not `rdi-reference`. For `add`, also provide a person label, device label and the device's WireGuard public key. The resulting summary supplies the settings for that device's VPN tunnel. Operator credential retrieval likewise uses the deployment name with `--environment`; see [Using your sandbox](USING-YOUR-SANDBOX.md).

| Operation | What it does |
| --- | --- |
| `status` | Reads the deployment: held or released, stages, the recorded workload check, locks, stored certificate expiry, and next operations. Safe at any time. |
| `deploy` | Builds and verifies workloads, retains the environment, then publishes/probes selected public names. Failure or cancellation before retention triggers teardown. **Do not re-run a deploy**: run `destroy` if resources remain, then dispatch a new `deploy`. |
| `pause` | Stops the hosts and keeps the disks. Disks, NAT and the gateway are still billed. |
| `resume` | Starts the hosts and verifies the workloads. With `public_access`, it publishes the two names again and probes them. If you use Register ID face login, then run [`face-login`](UPDATING-RUNNING-SANDBOX.md#after-a-fresh-deploy-set-up-face-login) again: the restart removes its plug-in. |
| `verify` | Checks the workloads of a running deployment. |
| `destroy` | **Permanently removes** the environment's resources and data. Type the selected profile again in `confirm`. Allowed at any time, also after the deploy authorization (72 hours) has expired. |

Deploying register-id does not automatically install the Keycloak face-login jar or bind its flow. After a fresh deployment, run the targeted `face-login` application update and verify a real sign-in. For the commands and the separate procedure for publishing changes to public routes, see [Updating a running sandbox](UPDATING-RUNNING-SANDBOX.md).

Status reports the latest recorded checks for the current host state, not live application health. Certificate dates come from the protected store and may differ from the certificates currently served. Use the personal VPN `list` operation for peer expiry and the application-update `status` operation for register-id.

After a failed deploy, run `status` and inspect the failed stage. Use `destroy` to remove remaining deployment/public-entry resources before a new deploy. For a reviewed public-route change on a healthy retained deployment, use the [entry refresh procedure](UPDATING-RUNNING-SANDBOX.md#publish-a-public-entry-change-on-a-running-deployment).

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
| VPN add or replace during teardown or after destroy | Avoid peer changes during deployment or teardown. Add/replace require the web hosts to exist and refuse after removal. List/revoke operate through the running gateway independently. |

Allow several hours for a full deployment. Do not push to the configured branch while a run is in progress; shared operations require its current head.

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

**What stays:** The orchestrator removes the selected deployment, not the one-time setup. The shared gateway and its disk, VPC and shared network, NAT gateway and Elastic IP, Terraform state bucket, GitHub OIDC provider and roles, protected stores and their KMS keys remain. The Route 53 hosted zone and its parent delegation also remain; deployment-owned DNS records are removed with the machines layer. GitHub repository secrets remain. Some of these resources continue to incur charges, including the gateway, disk, NAT and hosted zone. Protected-store objects are retained. Local bootstrap, key and store state files must also be preserved.

Destroy's VPN peer cleanup is best effort; check it separately as shown above. `destroy` never removes the one-time setup. To remove it, an AWS administrator follows [Teardown and destroy](TEARDOWN-AND-DESTROY.md).

## Public or private repository

| | Private repository | Public repository |
| --- | --- | --- |
| Who can read run logs, summaries and artifacts | Your collaborators | Everyone |
| What failure output shows | Recognised error lines, with secrets masked by pattern | Known facts only; no text is copied from logs. The masked full text is retained privately: in the protected store, or for the reference stage workflow under `runs/` in the state bucket, where not every file is masked |
| Unmasked diagnostics | Allowed (below) | Refused |
| Cost | Actions minutes are metered | |

Public run logs can show account, resource and host identifiers. Review workflow output before public use. Enable secret scanning, push protection, branch protection and approval for outside contributors' workflow runs.

## Unmasked diagnostic logging (private repositories only)

`allow_sensitive_debug_logs` is `false` by default. `true` turns off the kit's masking of diagnostic output, so run logs can contain **passwords, tokens, keys and kubeconfig contents** in clear text. Use it only to debug a failure you cannot otherwise explain.

- Honoured **only in a private repository** (or on your own computer); otherwise deployment is refused and diagnostics stay masked.
- GitHub still hides registered secrets, but not values derived from them.
- **Making a private repository public also publishes every past run log.** Delete runs made with this setting before changing visibility.
- Turn it back to `false` as soon as you have what you need.

## Things to know

- **Cost.** A running sandbox bills EC2, disks and NAT per hour. Destroy when you finish.
- **What the checks prove.** Workload verification checks presence and readiness. With `public_access`, one probe checks from outside that the two public names answer, and another probes the reviewed private addresses over the VPN using explicit hostname overrides. These overrides do not verify a laptop's DNS setup. No check opens a browser or signs in to a site; sign in by hand over the VPN as described in [Using your sandbox](USING-YOUR-SANDBOX.md). None of this proves MOSIP portal sign-in or a complete registration.
- **Pinned versions.** Source and chart versions are pinned in `upstream-lock.json`. Do not change a pin without a compatibility review.
- **Register-id installation.** RDI installs the pinned app if absent. Hackathon does so when public access selects `register-id` and `iam`; otherwise run application update with `check`, then `deploy`, using the environment name and current chain ID.
- **Register-id updates.** Use the application-update workflow on a retained, running environment while other operations are idle. A blank image digest selects the pinned image. Sessions and drafts use in-memory storage and may be lost on restart. See [Updating a running sandbox](UPDATING-RUNNING-SANDBOX.md) for updates, rollback and separate face-login setup.
- **Never commit** secrets, Terraform state, keys, kubeconfigs or VPN files.

## Local offline tests

**Run the tests with `run_synthetic_tests.py` (below), not with a bare `python3 -m unittest` or an editor's test button.** The shipped configuration is a placeholder; a bare run fails because it does not use the synthetic test configuration. Tests that need the locked chart cache are in `tests/needs_cache/` ([how to run them](CODE-STRUCTURE.md#tests-that-need-the-chart-cache)) and skip with a reason when the cache is absent.

After the repository has an initial commit, run `python3 scripts/implementation/run_synthetic_tests.py`. It copies the checkout to a temporary directory, excludes private inputs, and uses a synthetic account and domain only in that copy. It does not change your configuration. Tests requiring private inputs or a local chart cache can be skipped; CI fetches the locked public charts for broader coverage.

## Local checks before pushing code

Requires Python 3.10+, Terraform 1.16.0, Git, OpenSSL and nginx with stream support. Install once per clone; repeat after updating the hook scripts:

```sh
python3 scripts/implementation/install_public_push_hook.py --install-gitleaks
```

The installer adds pinned Gitleaks. The hook checks each pushed revision in a temporary clone using CI's Python tests, eligible Terraform tests and a secret scan of that revision's history. It caches verified packages and blocks pushes on failed checks or missing dependencies. Your configuration and global hooks stay unchanged. Unit-test Git fixtures ignore host Git configuration. Tests requiring unavailable private inputs are skipped, as in CI; local success cannot guarantee GitHub success. Use `git push --no-verify` only to explicitly bypass the checks.

For a custom `core.hooksPath` that forwards to repository hooks, add `--repository-hook-delegator` to the installer command. Review check-script changes: each revision runs its own checks; older revisions require the installed fallback. Reinstall after script updates, before pushing older revisions.

When changing deploy jobs, update and check the `refuse_deploy_rerun` job's dependency list so every deploy failure remains covered.

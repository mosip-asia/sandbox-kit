# How GitHub Actions accesses AWS

Sandbox Kit uses a GitHub-hosted runner to execute workflow code. The runner has tools such as AWS CLI, Terraform and Python. Installing a tool gives it no AWS permission. A job obtains temporary AWS credentials by exchanging a GitHub OpenID Connect (OIDC) token for an IAM role session.

A person needs an authorized **GitHub account** to dispatch a workflow. They do **not** need an AWS IAM user or their own AWS credentials for that dispatch. An AWS administrator establishes the trust, roles, permissions and shared network during the one-time [setup](SETUP-FROM-SCRATCH.md). Human retrieval of operator sign-ins uses the separate store-reader access described in [Using your sandbox](USING-YOUR-SANDBOX.md).

```mermaid
flowchart TB
    Admin["One-time setup by AWS administrator"] -.-> Trust["AWS IAM<br/>GitHub OIDC trust + scoped roles"]
    Admin -.-> Gateway["Shared WireGuard gateway<br/>Dedicated runner peer"]
    Person["Person with GitHub<br/>Write / Maintain / Admin access"] --> Dispatch["Dispatch a workflow<br/>on the configured branch"]
    Dispatch --> Runner["GitHub-hosted runner<br/>Check actor and registered scope"]
    Runner -->|"Job OIDC token<br/>id-token: write"| STS["AWS STS<br/>AssumeRoleWithWebIdentity"]
    Trust -.->|"Check repository identity,<br/>branch and audience"| STS
    STS -->|"Temporary role credentials"| Runner
    Runner -->|"AWS CLI / Terraform / SDK<br/>Signed AWS API requests"| APIs["AWS APIs<br/>EC2, S3, DNS, SSM;<br/>public entry when selected"]
    APIs -->|"Provision or manage<br/>approved resources"| Infra["Sandbox infrastructure"]
    Runner -->|"KIT_WIREGUARD_CONFIG<br/>Encrypted network tunnel"| Gateway
    Gateway -->|"Private network reachability"| Hosts["Private sandbox hosts<br/>SSH, Kubernetes and applications<br/>as needed by the job"]
    Hosts -.->|"Install, configure and verify"| Infra
```

The AWS API path creates and manages infrastructure using IAM permissions. The WireGuard path lets selected jobs reach private hosts to install and verify software. The tunnel does not grant IAM permissions. IAM credentials do not supply SSH or Kubernetes access; those jobs also use the appropriate host or cluster credentials. Capacity-only API work does not need a tunnel to create EC2 instances.

## What authorizes a job?

| Boundary | What the Kit checks or supplies |
| --- | --- |
| GitHub operator | The shared actor check requires a human workflow dispatch and current Write, Maintain or Admin repository access. An optional `github.authorized_actor_ids` list narrows the allowed people. |
| Registered target | Workflows validate the repository, configured branch, environment, AWS account and region before selecting the role. |
| AWS trust | The role accepts `sts:AssumeRoleWithWebIdentity` from GitHub's OIDC provider. Audience must be `sts.amazonaws.com`; the subject binds the configured repository, immutable owner/repository IDs and branch. Setup configures the matching GitHub subject. |
| AWS permissions | Policies on the selected role determine the permitted AWS actions and resources. The dispatcher does not lend the job their own AWS permissions. |
| Execution controls | Ownership records, guards, reviewed plans and single-use claims constrain lifecycle execution in addition to IAM. They are application controls, not extra IAM grants. |
| Private access | The runner's WireGuard secret provides network access. Separate generated SSH keys, kubeconfigs and application credentials authorize the operations performed through that network. |

The `GITHUB_TOKEN` used for repository/API checks is distinct from both the OIDC token and the AWS session credentials. `id-token: write` permits requesting an OIDC token; AWS still has to accept the token and authorize the role session.

## Which AWS permissions does it have?

**Least privilege and separation of duties:** the bootstrap defines one environment role named `sandboxkit-actions-env-<environment-id>` for each registered environment and a separate `sandboxkit-actions-shared-<shared-base-id>` role. Jobs select the role for their task. These are configured workflow permissions, not a claim about every policy currently attached in an AWS account.

| Role or permission area | High-level scope in the code |
| --- | --- |
| Environment state | Its environment S3 state prefix, layer lock files and operation guard. State object read/write and lock/guard deletion are separately scoped. |
| Environment infrastructure | When deployment permissions are configured: EC2 inventory and quota reads, and permitted machine, disk, security-group and key operations using region, VPC/subnet, image and ownership restrictions as applicable. Includes lifecycle actions such as start, stop and termination. |
| DNS and optional public entry | The configured DNS scope and validation records. When enabled, selected public-entry load-balancer, listener, security-group and DNS actions. The entry policy includes a narrowly conditioned service-linked-role creation permission, so it is not accurate to say the runner has no IAM action at all. |
| Personal VPN management | Execute the named VPN peer SSM document on the registered gateway and read its result. This is separate from the runner's WireGuard connection. |
| Protected store | Separately configured encrypted store access for the registered runner role. Human store-reader roles are configured independently. |
| Shared operations | Shared state/guard access, updating the existing VPN peer document and starting/stopping the tagged WireGuard gateway. The shared gateway policy does not grant gateway termination or network/NAT/IAM changes. Initial shared infrastructure is created by the administrator. |

The role session ceiling is six hours for environment roles and one hour for the shared role. Jobs request their own session duration within that ceiling; for example, cluster apply requests six hours for MOSIP and two hours for other stages. This is credential lifetime, not the elapsed time of an entire multi-job deployment. Jobs obtain their own credentials rather than sharing one session across the full workflow.

The repository and configured branch are a security boundary: the trust identifies the repository/branch, not an individual human or one particular workflow file. The actor check is enforced by workflow code. Protect changes to trusted workflow code and configuration accordingly. Account policies, permissions boundaries or organization controls can further restrict effective AWS permissions.

## If access fails

| Symptom | First check |
| --- | --- |
| Actor authorization refused | GitHub Write/Maintain/Admin access, optional actor allowlist, registered repository/branch and dispatcher identity. |
| OIDC role assumption refused | Bootstrap trust, GitHub OIDC subject configuration, repository/owner IDs, branch, audience and `id-token: write`. |
| AWS `AccessDenied` after authentication | The selected role's policy for that action and resource, region and ownership conditions, and whether the required bootstrap pass or optional feature permission was applied. Avoid substituting administrator keys in the runner. |
| AWS calls succeed but private hosts cannot be reached | Gateway state, current runner WireGuard secret, routes and target host health. Then check SSH/Kubernetes credentials separately. |
| Guard or ownership refusal | Inspect the active operation and retained state. Follow the documented recovery procedure before retrying a mutation. |

## Code references

- [Bootstrap trust, roles and state permissions](../terraform/bootstrap/main.tf)
- [RDI deployment permissions](../terraform/bootstrap/foundation-policy.tf) and [selection-profile permissions](../terraform/bootstrap/foundation-selection-policy.tf)
- [DNS scope](../terraform/bootstrap/dns-statements.tf) and [optional public-entry permissions](../terraform/bootstrap/public-entry-policy.tf)
- [VPN peer permissions](../terraform/bootstrap/vpn-access-policy.tf), [shared document permissions](../terraform/bootstrap/shared-document-policy.tf) and [gateway permissions](../terraform/bootstrap/shared-gateway-policy.tf)
- [Protected store module](../terraform/modules/chain-protected-store/main.tf)
- [Actor check action](../.github/actions/verify-authorized-actor/action.yml) and [actor validation](../scripts/operations/orchestrator_actor.py)
- [Capacity apply](../.github/workflows/sandbox-kit-chain-capacity-apply.yml), [host bootstrap](../.github/workflows/sandbox-kit-chain-hosts-apply.yml) and [cluster apply](../.github/workflows/sandbox-kit-chain-cluster-apply.yml)

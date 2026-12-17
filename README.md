# MOSIP Sandbox Kit

**Configurable MOSIP sandboxes for development, demos and training, run from GitHub Actions.**

Sandbox Kit deploys and manages a MOSIP environment on AWS through a reviewed lifecycle. You describe your account and environments in one file, [`sandbox-kit.config.json`](sandbox-kit.config.json), add a few repository secrets, and start the workflows from the **Actions** tab. It builds on [MOSIP Infra](https://github.com/mosip/infra).

## Why Sandbox Kit?

- **A simpler starting point:** configure your deployment in one file, then start it with a single GitHub Actions workflow dispatch after the one-time setup.
- **Repeatable deployments:** pinned versions of MOSIP components, charts and tools reduce moving parts and make it easier to reproduce a tested configuration.
- **Use only the footprint you need:** choose the full reference deployment or the smaller Hackathon profile for your use case.
- **Save on idle compute:** pause overnight or for longer periods, retain disks and deployment credentials, then resume and recheck the environment. Shared infrastructure and storage continue to incur charges while paused.
- **Operate from GitHub:** check status, verify, pause, resume and destroy through the same lifecycle workflow, with automated workload checks.
- **Connect securely:** register individual WireGuard peers and retrieve operator credentials from the protected store.
- **Iterate without rebuilding MOSIP:** update register-id separately on a running RDI or Hackathon-small deployment.

## Design principles

- **Reproducibility:** configuration and pinned dependencies define the deployment inputs.
- **Least privilege and separation of duties:** workflows use environment-scoped AWS roles and a separate shared role; administrator setup and human credential retrieval use separate access paths.
- **Fail closed:** mutation gates refuse unverified authorization, stale reviews or conflicting ownership.
- **Private by default:** personal VPN access is individual; public access requires an explicit selection and exposes only approved routes.

## Profiles and sizes

| Profile | What it runs | Deployment compute |
|---|---|---|
| `rdi-reference` | The declared scope of a pinned MOSIP Infra demo reference | 82 vCPUs, 328 GiB RAM across 11 instances |
| `hackathon-small` | Selected core MOSIP services and their dependencies | 10 vCPUs, 72 GiB RAM across 2 instances |

Each deployment also uses the shared WireGuard host, configured as 2 vCPUs and 4 GiB RAM.

eSignet is optional and off by default.

### One profile per repository and AWS account

Each repository and AWS account runs **one profile**. Configure a single environment in your copy, with one account, one domain and one set of generated secrets. To run another profile, such as `hackathon-small` next to `rdi-reference`, create another copy and set it up in its own AWS account or organization.

## Workflows you can run

| Workflow shown by name | What you can do |
|---|---|
| **Sandbox Kit orchestrator** | Deploy, check status, verify, pause, resume or destroy an environment. |
| **Sandbox Kit personal VPN access** | Add, replace, revoke or list personal VPN peers. |
| **Sandbox Kit application update** | Check, deploy, configure face login, view status or roll back register-id without rebuilding MOSIP. |
| **Sandbox Kit shared VPN gateway control** | Start or stop the retained shared gateway when no deployment needs it. |

Other workflow files provide internal stages and automated CI.

## Lifecycle

Run `sandbox-kit-orchestrator.yml` from GitHub Actions with a profile and an operation. Choose `rdi-reference` or `hackathon-small`. Each choice must match exactly one configured deployment; the workflow resolves its deployment ID from the configuration. A repository supports one active deployment at a time.

| Operation | What it does |
|---|---|
| `deploy` | Deploy and verify the selected configuration, then retain the environment for use. |
| `status` | Report the deployment and available next actions. |
| `verify` | Recheck the workloads of a running deployment. |
| `pause` | Stop the deployment EC2 hosts while retaining disks, data and credentials. |
| `resume` | Start the hosts and recheck the workloads. If you use Register ID face login, then run [`face-login`](docs/UPDATING-RUNNING-SANDBOX.md#after-a-fresh-deploy-set-up-face-login) again: the restart removes its plug-in. |
| `destroy` | Review and remove the deployment, check the inventory and release ownership. |

**While paused:** The shared WireGuard gateway stays running, so a valid VPN peer can connect, but sandbox sites and applications are unavailable until `resume`. On-Demand compute charges for the stopped deployment instances stop; retained disks, the shared gateway, NAT gateway and other retained AWS resources continue to incur charges.

```mermaid
flowchart TB
    SELECT["Choose a profile"]
    SETUP["Manual one-time setup<br/>Configure AWS, VPN and secrets"]
    DEPLOY["Deploy<br/>Build and check the environment"]
    VERIFY["Verify<br/>Check workloads"]
    ACCESS["Manual access setup<br/>Connect VPN and retrieve sign-ins"]
    RUNNING["Environment ready for use"]
    SELECT --> SETUP --> DEPLOY --> VERIFY --> ACCESS --> RUNNING

    PAUSE["Pause<br/>Stop deployment hosts and retain data"]
    PAUSED["Environment paused"]
    RESUME["Resume<br/>Start hosts and recheck recovery"]
    RUNNING -->|"Finish for now"| PAUSE --> PAUSED
    PAUSED -->|"Continue using environment"| RESUME --> VERIFY
    RUNNING -->|"Check again"| VERIFY

    STATUS["Status<br/>Report state and available actions"]
    SELECT -.-> STATUS
    RUNNING -.-> STATUS
    PAUSED -.-> STATUS

    DESTROY["Destroy<br/>Review, remove and release ownership"]
    CLEANUP["Manual checks and cleanup<br/>Check resources and revoke remaining VPN peers"]
    REMOVED["Environment removed"]
    REMOVE_SETUP["Optional: remove shared setup<br/>AWS administrator runs cleanup"]
    RUNNING -->|"Retire environment"| DESTROY --> CLEANUP --> REMOVED
    PAUSED -->|"Retire environment"| DESTROY
    REMOVED -.-> STATUS
    REMOVED -->|"Finished with Sandbox Kit"| REMOVE_SETUP

    classDef action fill:#ffedd5,stroke:#ea580c,color:#7c2d12
    classDef running fill:#dbeafe,stroke:#2563eb,color:#172554
    classDef paused fill:#f3e8ff,stroke:#9333ea,color:#3b0764
    classDef neutral fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class DEPLOY,VERIFY,PAUSE,RESUME,STATUS,DESTROY action
    class RUNNING running
    class PAUSED paused
    class SELECT,SETUP,ACCESS,CLEANUP,REMOVED,REMOVE_SETUP neutral
```

A retained environment remains running until paused or destroyed. Protected generation secret objects remain after destroy; see the setup guide for their lifecycle.

## Guides

- [Setup from scratch](docs/SETUP-FROM-SCRATCH.md): account, domain, bootstrap and first deploy.
- [Using your sandbox](docs/USING-YOUR-SANDBOX.md): personal VPN, site addresses and sign-ins.
- [Updating a running sandbox](docs/UPDATING-RUNNING-SANDBOX.md): Register ID, face login and public-entry changes.
- [Face login](docs/FACE-LOGIN.md): set up face login after a deploy, and fix it when it fails.
- [Code structure and maintenance](docs/CODE-STRUCTURE.md): repository map, pins, tests and CI.
- [Dependency upgrades](docs/DEPENDENCY-UPGRADES.md): review pins, compatibility and validation.
- [Networking](docs/NETWORKING.md): public/VPN diagrams, DNS, troubleshooting and modification points.
- [Runner access to AWS](docs/RUNNER-AWS-ACCESS.md): OIDC, IAM roles and private access.
- [Access and logs](docs/OBV-PLANE.md): operator tools, metrics and diagnostics.
- [Teardown and destroy](docs/TEARDOWN-AND-DESTROY.md): remove a deployment or the one-time setup.

## Before you start

- Make your own copy: on GitHub, choose **Use this template > Create a new repository** and select **Private**. Anyone can read a public repository's run logs, and a fork of a public repository cannot be made private.
- A copy starts with one commit and no link to this repository, so it does not receive later updates by itself. Secrets and AWS access are not copied: each copy needs its own setup.
- You need an AWS account, a Route 53 domain, enough EC2 vCPU quota and GitHub operator access. The setup guide lists each one.
- Never commit secrets, Terraform state, keys, kubeconfigs or VPN files.

## Contributing

Issues and pull requests are welcome. Releases are cut by the maintainers, so an accepted change may arrive as part of a later release commit. The kit ships the lifecycle workflows only; build your own acceptance or test campaigns in your copy.

## Licence

The public distribution uses Apache License 2.0. Some files come from other projects and keep their own licence: see [THIRD-PARTY.md](THIRD-PARTY.md) and the public distribution's LICENSE and NOTICE files.

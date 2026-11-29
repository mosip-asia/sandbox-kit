# MOSIP Sandbox Kit

**Configurable MOSIP sandboxes for development, demos and training, run from GitHub Actions.**

Sandbox Kit deploys and manages a MOSIP environment on AWS through a reviewed lifecycle. You describe your account and environments in one file, [`sandbox-kit.config.json`](sandbox-kit.config.json), add a few repository secrets, and start the workflows from the **Actions** tab. It builds on [MOSIP Infra](https://github.com/mosip/infra).

> **Work in progress.** Only the combinations marked *supported* below have been proven. Everything else ships so you can try and extend it.

## Profiles and sizes

| Profile | What it runs | Sizes | Supported |
|---|---|---|---|
| `rdi-reference` | The declared scope of a pinned MOSIP Infra demo reference | `full` | none yet |
| `hackathon` | Selected core MOSIP services and their dependencies | `nano`, `small`, `full` | none yet |

eSignet is optional and off by default.

## Workflows you can run

| Workflow shown by name | What you can do |
|---|---|
| **Sandbox Kit orchestrator** | Deploy, check status, verify, pause, resume or destroy an environment. |
| **Sandbox Kit personal VPN access** | Add, replace, revoke or list personal VPN peers. |
| **Sandbox Kit application update** | Check, deploy, inspect or roll back register-id without rebuilding MOSIP. |

Other workflow files are reusable internal steps or automated CI.

## Lifecycle

Run `sandbox-kit-orchestrator.yml` from GitHub Actions with the environment ID and an operation. A repository supports one active deployment at a time.

| Operation | What it does |
|---|---|
| `deploy` | Deploy and verify the selected configuration, then retain the environment for use. |
| `status` | Report the deployment and available next actions. |
| `verify` | Recheck a running deployment and its supported browser journey. |
| `pause` | Stop deployment hosts while retaining their storage and credentials. |
| `resume` | Start the hosts and recheck workloads and the browser journey. |
| `destroy` | Review and remove the deployment, check the inventory and release ownership. |

For the one-time setup, see [Setup from scratch](docs/SETUP-FROM-SCRATCH.md). For personal VPN access, site addresses and credentials, see [Using your sandbox](docs/USING-YOUR-SANDBOX.md). A retained environment remains running until paused or destroyed. Destroy does not currently delete the protected generation's retained secret objects; see the setup guide for its limitations.

## Before you start

- Run your fork as a **private** repository. Anyone can read a public repository's run logs.
- You need an AWS account, a Route 53 domain, enough EC2 vCPU quota and your numeric GitHub user ID. The setup guide lists each one.
- Never commit secrets, Terraform state, keys, kubeconfigs or VPN files.

## Contributing

Issues and pull requests are welcome. Releases are cut by the maintainers, so an accepted change may arrive as part of a later release commit. The kit ships the lifecycle workflows only; build your own acceptance or test campaigns in your fork.

## Licence

The public distribution uses Apache License 2.0. Some files come from other projects and keep their own licence: see [THIRD-PARTY.md](THIRD-PARTY.md) and the public distribution's LICENSE and NOTICE files.

For iterative register-id work on a retained RDI deployment, use the application update workflow described in [Using your sandbox](docs/USING-YOUR-SANDBOX.md). It updates the application without rebuilding the environment.

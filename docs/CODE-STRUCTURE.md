# Code structure and maintenance

This guide maps the repository for maintainers. See [setup](SETUP-FROM-SCRATCH.md) for deployment and [networking](NETWORKING.md) for traffic paths.

## How the pieces fit

```mermaid
flowchart TD
  User[Operator] --> Actions[GitHub Actions workflows]
  Config[sandbox-kit.config.json] --> Actions
  Actions --> Operations[scripts/operations: gates and runners]
  Operations --> Inputs[scripts/implementation: compile and validate]
  Inputs --> Pins[Locks and profiles]
  Operations --> TF[Terraform layers and modules]
  Operations --> App[Register ID integration]
  TF --> Environment[AWS and Kubernetes]
  App --> Environment
  Tests[Tests and CI] -.-> Operations
  Tests -.-> TF
```

| Location | What to find |
| --- | --- |
| [.github/workflows](../.github/workflows/) | Orchestrator, personal VPN, app update, reusable stages and CI. |
| [.github/actions](../.github/actions/) | Shared actor authorization action. |
| [sandbox-kit.config.json](../sandbox-kit.config.json) | Account, networking, profiles and feature selection for an installation. |
| [scripts/operations](../scripts/operations/) | Lifecycle gates, state, runners, VPN, public entry, verification and recovery. |
| [scripts/implementation](../scripts/implementation/) | Input compilation, dependency fetching, profile rendering and CI helpers. |
| [scripts/diagnostics](../scripts/diagnostics/) | Register ID integration, chart, source manifest and setup material. |
| [terraform/bootstrap](../terraform/bootstrap/) | GitHub OIDC trust, AWS roles and workflow permissions. |
| [terraform/layers](../terraform/layers/) | Shared base, machines, platform and MOSIP layers. |
| [terraform/modules](../terraform/modules/) | Reusable infrastructure and application modules. |
| [terraform/profiles](../terraform/profiles/) | Profile selections, machine definitions and sizing. |
| [terraform/upstream](../terraform/upstream/) | Selected upstream templates and artifact records. |
| [terraform/chain-protected-key](../terraform/chain-protected-key/) and [chain-protected-store](../terraform/chain-protected-store/) | Key and protected store setup. |
| [tests](../tests/) | Python tests and fixtures. Terraform tests live alongside their modules and layers. |
| [docs](.) | Setup, access, operations, networking and teardown guides. |

## Stack at a glance

GitHub Actions coordinates Python and shell tools. Terraform manages AWS infrastructure, including EC2, IAM, S3 and Route 53. WireGuard provides private access. The environment runs Kubernetes/RKE2, Helm charts, Istio and MOSIP services. Register ID integrates with Keycloak and MOSIP APIs. See [runner permissions](RUNNER-AWS-ACCESS.md) and [networking](NETWORKING.md).

## Pins and updates

Use the [dependency upgrade guide](DEPENDENCY-UPGRADES.md) to plan and validate a change.

| Location | What it records |
| --- | --- |
| [upstream-lock.json](../upstream-lock.json) | Primary upstream sources, charts, images and artifact checksums. |
| [upstream-corrections.json](../upstream-corrections.json) | Reviewed corrections to upstream inputs. |
| [eSignet lock](../terraform/esignet-lock.json), [OS package lock](../terraform/os-package-lock.json) and [upstream records](../terraform/upstream/) | Additional component and package pins. |
| [Register ID source manifest](../scripts/diagnostics/register-id/source-manifest.json) | Source revision, image and Redis digests, Helm version and vendored chart hashes. |
| [Profiles](../terraform/profiles/) | Supported workload selections, sizing and generated ordering data. |
| [CI workflow](../.github/workflows/sandbox-kit-ci.yml) and [CI helper](../scripts/implementation/public_ci_checks.py) | GitHub Actions, Terraform and Gitleaks versions used in CI. |

For an update, identify the source, artifact and profile records that consume it. Review compatibility and provenance, refresh relevant hashes and derived files, and run affected tests and CI. For selection changes, [profile_tiers.py](../scripts/implementation/profile_tiers.py) generates and checks tier ordering. Register ID chart changes also require matching file hashes in its manifest.

An app image digest selected in the application-update workflow updates the running application, not the repository's pinned default. See [updating a running sandbox](UPDATING-RUNNING-SANDBOX.md).

## Tests and CI

```mermaid
flowchart LR
  Change[Code or pin change] --> Local[Synthetic Python tests]
  Change --> Hook[Optional local pre-push guard]
  Change --> CI[GitHub CI: PR and push to main]
  CI --> Unit[Python unit tests]
  CI --> TF[Eligible offline Terraform tests]
  CI --> Secrets[Gitleaks history scan]
  Unit --> Review[Review results and skips]
  TF --> Review
  Secrets --> Review
```

From the repository root, after an initial commit:

```sh
python3 scripts/implementation/run_synthetic_tests.py
```

This creates an isolated copy with synthetic configuration. Tests requiring unavailable inputs can skip. For the chart-cache tests, see [below](#tests-that-need-the-chart-cache).

### Tests that need the chart cache

The tests in `tests/needs_cache/` render and compile real charts, so they skip without the locked chart cache. The command above copies the checkout without `private/` and cannot see that cache. Fill the cache, then run the folder directly:

```sh
python3 scripts/implementation/fetch_locked_charts.py
python3 -m unittest discover -s tests/needs_cache -t tests
```

Some of them also need the maintainers' retained reviews or source Git cache (`scripts/implementation/fetch_locked_sources.py`), and stay skipped elsewhere.

### Local push guard

Install the local pre-push guard and pinned Gitleaks with:

```sh
python3 scripts/implementation/install_public_push_hook.py --install-gitleaks
```

The guard needs Python 3.10+, Git, OpenSSL, nginx with stream support and Terraform 1.16.0. It checks committed revisions in a temporary clone. See [local checks](SETUP-FROM-SCRATCH.md#local-checks-before-pushing-code).

CI runs three jobs:

- **Python unit tests** exercise workflow and operational logic using synthetic inputs and fetched locked public charts.
- **Terraform tests** initialize without a backend and test eligible directories. Missing locked packages fail the check. Directories needing other unavailable inputs are reported as skipped.
- **Secret scan** checks reachable Git history with pinned Gitleaks and redacts findings.

CI uses no deployment credentials and does not create an environment. Passing CI does not establish a live deployment or browser journey. Review skipped tests and verify deployment behavior separately.

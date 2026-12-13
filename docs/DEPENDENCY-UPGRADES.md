# Dependency upgrades

Sandbox Kit pins a compatible set of sources, charts, images and tools. An upgrade can affect both profiles, generated inputs, permissions and the behavior of a retained environment. Plan and review the affected combination before applying it.

## Find the affected records

| Change | Inspect |
| --- | --- |
| MOSIP source, chart or image | [upstream-lock.json](../upstream-lock.json), [upstream corrections](../upstream-corrections.json), affected [upstream records](../terraform/upstream/) and profile selections. |
| eSignet | [eSignet lock](../terraform/esignet-lock.json), profile selection and the applicable integration tests. |
| OS packages or system tooling | [OS package lock](../terraform/os-package-lock.json), related package inputs and payload records, and foundation consumers. |
| Register ID or its chart | [Source manifest](../scripts/diagnostics/register-id/source-manifest.json), vendored chart, image digest, face provider and [application integration](../scripts/diagnostics/app_register_id.py). Review Keycloak and public-route compatibility. |
| Terraform, GitHub Actions or CI tools | [CI workflow](../.github/workflows/sandbox-kit-ci.yml), [CI helper](../scripts/implementation/public_ci_checks.py) and the relevant Terraform provider constraints. |
| Profile selection or sizing | [Profiles](../terraform/profiles/), generated tier data, component dependencies and machine definitions. |

## Review and prepare

1. Define the affected profiles, components and upgrade path. Read upstream release notes, license changes and compatibility requirements. Identify data migrations, persistence requirements, rollback constraints and operational downtime.
2. Inspect the current lock and its consumers. Update the appropriate source revision, immutable artifact digest and checksum records together. Review vendored source and any corrections rather than assuming an existing correction still applies.
3. For Register ID, review the chart against the chosen source, update its manifest hashes and image information, and check the face provider, Keycloak configuration and public route allowlist together. An application-update image digest is an override for the running app; it does not change the default pin.
4. When selection or ordering changes, regenerate the affected tier files using [profile_tiers.py](../scripts/implementation/profile_tiers.py). For example:

   ```sh
   python3 scripts/implementation/profile_tiers.py --profile hackathon --write
   python3 scripts/implementation/profile_tiers.py --profile hackathon --check
   ```

   Review generated output and its binding to the selection. Apply the equivalent check to each affected supported profile.
5. Review the full diff, including hashes, rendered inputs and permissions. Keep credentials and downloaded artifacts out of commits. Do not treat a newly assembled lock as deployment authorization.

## Validate and release

```mermaid
flowchart LR
  Scope[Scope and compatibility] --> Pins[Update pins and derived inputs]
  Pins --> Tests[Focused tests and synthetic suite]
  Tests --> CI[CI and review]
  CI --> Live[Review and test an appropriate deployment path]
  Live --> Release[Document result and release]
```

- Run focused tests for affected components, then the synthetic suite and applicable cached-chart tests in [code structure](CODE-STRUCTURE.md#tests-and-ci). Review skips. Run the local pre-push guard when configured and check GitHub CI.
- Verify behavior for each affected profile using a reviewed deployment or retained-environment update appropriate to the change. Include installation, health checks, relevant user journeys and recovery or rollback where applicable.
- For a public route change, review the route policy and probes and use the supported [public-entry refresh procedure](UPDATING-RUNNING-SANDBOX.md#publish-a-public-entry-change-on-a-running-deployment). A route refresh is not a general infrastructure migration.
- Capture the tested versions, results, limitations and any manual actions in release notes. Keep a rollback plan matched to the data and infrastructure changes; rolling back an image alone may not reverse a migration.

CI validates synthetic inputs and eligible offline Terraform tests. It does not establish a successful live upgrade or end-to-end sign-in.

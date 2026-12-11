# Updating a running sandbox

Use this guide to choose the workflow for a retained, running deployment. A commit on `main` changes the code available to workflows; it does not by itself apply the change to a running environment. Do not run an application update or a public-entry refresh while another deployment, lifecycle operation, or application update is active. Check the repository, account, profile, current branch head, and workflow runs first. Use a newly dispatched workflow, not a re-run of a deploy.

```mermaid
flowchart TD
    Start["Change reviewed, committed, pushed, and CI passed"] --> Choice{"What needs updating?"}
    Choice -->|"Public entry routes or probes"| Verify["Orchestrator: verify with retry_public_entry"]
    Verify -->|"Workload verification passes"| Remove["Remove the current public entry"]
    Remove --> Publish["Publish the updated entry"]
    Publish --> Probes["Run public and private probes"]
    Probes -->|"Pass"| Journey["Test the affected user journey"]
    Publish -.->|"Failure"| Down["Entry may remain unavailable; inspect the run"]
    Probes -.->|"Failure"| Down
    Choice -->|"Register ID image or chart"| App["Application update: check, then deploy"]
    Choice -->|"Face-login jar or realm flow"| Face["Application update: face-login"]
    Choice -->|"Shared base or infrastructure"| Infra["Reviewed plan and administrator apply"]
    Fresh["Fresh deploy with Register ID"] --> Face
    Restart["Keycloak pod restart or replacement"] --> Face
    Face --> Person["A person tests face sign-in"]
```

| What changed | What to run | What it does not do |
| --- | --- | --- |
| Public entry route policy or probe | Orchestrator `verify` with `retry_public_entry=true` | Does not upgrade register-id or install the face-login jar |
| register-id image or chart | Application update `check`, then `deploy` | Does not rebuild the MOSIP environment or automatically install the face-login jar |
| Face-login jar or realm flow | Application update `face-login` | Does not redeploy MOSIP or update the public-entry policy |
| Shared base, bootstrap, or other infrastructure | Follow the relevant reviewed plan and administrator apply procedure in [Setup from scratch](SETUP-FROM-SCRATCH.md) | A public-entry retry does not apply those changes |

## After a fresh deploy: set up face login

When a Hackathon environment selects `register-id` and `iam` for public access, deploy installs the pinned register-id image if absent and publishes its entry. It does **not** install the Keycloak face-login jar or bind the `register-id` realm's face flow. My ID may therefore show a username/password flow even though the app and face script are reachable.

Run the application-update workflow with `operation=face-login`, the environment ID and the current chain ID from orchestrator `status`. For example, select environment `hackathon-small` in **Sandbox Kit application update**, or run:

```bash
gh workflow run sandbox-kit-app-update.yml --repo mosip-asia/sandbox-kit --ref main \
  -f operation=face-login \
  -f environment=hackathon-small \
  -f chain_id="<current-chain-id>"
```

The workflow verifies the jar checksum, installs it in the running Keycloak pod, and configures the face flow in the `register-id` realm using the existing application redeem secret. Do not copy the secret into the command or a chat. Check that the run succeeds and its summary reports `face_login_ready`, then have a person test My ID sign-in with an enrolled ID and face. A `200` response for the face script alone is not an end-to-end sign-in test.

The jar is copied into the pod and does not persist across a Keycloak restart or replacement. After one, run `face-login` again. If the workflow fails, a partial jar or flow change may already exist; inspect the run before retrying. See the [face-login runbook](../scripts/diagnostics/docs/face-login-setup.md) for prerequisites, results and failure reasons.

```mermaid
flowchart LR
    DEPLOY["Fresh Hackathon deploy<br/>with public register-id and IAM"] --> APP["Register-id installed if absent<br/>Public entry published"]
    APP --> FACE["Application update: face-login<br/>Verify and install jar; configure realm"]
    FACE -->|"face_login_ready"| TEST["Person tests sign-in<br/>with enrolled ID and face"]
    FACE -->|"Failure"| INSPECT["Inspect run for partial changes<br/>before retrying"]
    RESTART["Keycloak pod restarts<br/>or is replaced"] --> FACE
```

**Known gap:** A future deploy path could run this setup automatically after register-id is ready and before advertising face login as ready. That change should define failure and cleanup behavior, cover both profiles, and address provider persistence across Keycloak restarts. The current workflow does not implement that automation or persistence.

## Publish a public-entry change on a running deployment

Use this for a reviewed route allow-list or public-entry probe change, such as a Staff and Desk route update. This is the workflow pattern used for the Hackathon public-entry refresh:

1. Review and test the change, commit and push it to the configured `main` branch, and wait for CI to pass on that commit. Do not move the branch head while a public run is active; some jobs refuse a run whose commit is no longer the head.
2. Confirm the running deployment is retained and healthy, its profile selects both public applications, and no other deployment or application update is active. The `verify` operation checks the retained deployment before changing its entry.
3. In **Sandbox Kit orchestrator**, start a new run with `operation=verify`, `profile=hackathon-small`, and `retry_public_entry` checked. For the public repository, the equivalent command is:

   ```bash
   gh workflow run sandbox-kit-orchestrator.yml --repo mosip-asia/sandbox-kit --ref main \
     -f operation=verify \
     -f profile=hackathon-small \
     -F retry_public_entry=true
   ```

4. Wait for the entire run. After workload verification, it removes the existing entry, publishes the new one, and performs public and private probes. The removal causes a public-access interruption. If publication or a probe fails, cleanup attempts to remove the replacement; it does not restore the previous entry, so public login may remain unavailable. Inspect the failed stage and review the cause before deciding how to retry.
5. Test the changed routes from outside the VPN and check that private-only routes remain blocked. Anonymous probe success does not prove a real Staff sign-in, role restrictions, logout, or face login; test the relevant user journey separately.

The workflow can refresh the entry of a retained deployment; it is not a substitute for an application upgrade. The Staff and Desk routes expose additional authenticated APIs. Review their authorization and the pinned application version before publication. Test sign-out and timed-out login restart after publishing the corresponding IAM routes.

```mermaid
flowchart TD
    READY["Reviewed change on current branch head<br/>Retained deployment; no competing operation"] --> VERIFY["New verify run with<br/>retry_public_entry enabled"]
    VERIFY -->|"Workloads pass"| REMOVE["Remove existing public entry<br/>Public access interrupted"]
    REMOVE --> PUBLISH["Publish replacement"]
    PUBLISH --> PROBE["Public and private probes"]
    PROBE -->|"Pass"| JOURNEY["Test affected user journeys<br/>and private-only routes"]
    PUBLISH -->|"Failure"| CLEANUP["Cleanup attempts to remove replacement<br/>Previous entry is not restored"]
    PROBE -->|"Failure"| CLEANUP
    CLEANUP --> INSPECT["Inspect failed stage<br/>before deciding how to retry"]
```

## Update register-id on the retained environment

Use **Sandbox Kit application update** with the environment ID and current chain ID. Run `check` first, then `deploy` when ready; leaving `image_digest` blank selects the pinned image. The update can also take a digest from the pinned repository, so verify the image being installed and its route compatibility rather than assuming every digest has the pinned source's behavior. `rollback` is available for a previously installed image. Application restarts can discard in-memory sessions and drafts. Recheck face-login readiness after Keycloak restarts, and republish the public entry separately only if its policy also changed.

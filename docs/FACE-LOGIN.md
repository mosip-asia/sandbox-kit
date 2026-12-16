# register-id face login on a running Sandbox Kit environment

This runbook is for an infra admin who can dispatch this repository's workflows. It covers steps 3 and 4 of the pinned [Keycloak setup guide](https://github.com/mosip-asia/dpi-register-id/blob/5e0b3df5df1fc5d79a9b277b6a361b0a68d15074/docs/kit-keycloak-setup.md):

- **Step 3:** install the face-login plug-in jar in Keycloak.
- **Step 4:** set up the login flow in realm `register-id`.

The **Application update** workflow does both steps with one command, operation `face-login`. You need no `kubectl`, VPN or Keycloak console access.

**A fresh deploy does not run this operation automatically.** Even when deploy installs register-id and publishes its pages, the jar and the `register-id` browser flow are not configured by that deploy. My ID can therefore show only the username/password flow until `face-login` succeeds. Run it after each fresh deployment, before telling people face login is ready. This is a targeted update of the running environment, not another full deploy. The `face_script_http=200` check alone does not prove that the provider is installed or that a person can sign in.

For the distinction between application updates, public-entry changes, and infrastructure changes, see [Updating a running sandbox](UPDATING-RUNNING-SANDBOX.md).

## What it changes, and what it never touches

| Changes | Never touches |
|---|---|
| One file in the Keycloak pod: `/opt/bitnami/keycloak/standalone/deployments/register-id-face-login.jar`, from the v0.1.0 release, with its SHA-256 checked | Keycloak's pod, StatefulSet or settings: nothing restarts |
| In realm `register-id` only: the flow `register id face`, the face step's settings `register-id face login`, and the realm's browser flow binding | Realm `mosip` and every MOSIP console's login |
| Nothing in the `register-id` namespace | The application, its Secret and its Helm release |

It is safe to run again. Each part is made only when it is missing, so a second run changes nothing. If someone has already built a flow called `register id face` with other steps in it, the run refuses and leaves that flow alone.

## Before you start

1. **register-id v0.1.0 is deployed.** The pinned chart in `scripts/diagnostics/register-id/source-manifest.json` is commit `5e0b3df`. If it isn't deployed yet, run the same workflow with operation `deploy` first. The deploy creates realm `register-id` and the secret `FACE_LOGIN_REDEEM_SECRET` that `face-login` needs.
2. **You have the chain ID.** Run the orchestrator's `status` operation for your environment and copy the `chain-…` value from it.
3. **No deployment or app update is running.** The workflow checks this itself and refuses if one is.

## The command

```bash
gh workflow run sandbox-kit-app-update.yml --ref main \
  -f operation=face-login \
  -f environment=<environment-id> \
  -f chain_id=<chain-id>
```

You can also use the Actions tab: **Sandbox Kit application update** → **Run workflow** → operation `face-login`.

The run summary shows one line, for example:

```text
Result: face_login_ready.
Face login: jar=installed provider=loaded flow=created config=created binding=set face_script_http=200
```

| Field | Meaning |
|---|---|
| `jar` | `installed` (copied now) or `already_present` (same checksum already in the pod) |
| `provider` | `loaded`: Keycloak lists `register-id-face-login` as an authenticator |
| `flow` | `created` or `present` |
| `config` | `created`, `updated` (for example after a new redeem secret) or `unchanged` |
| `binding` | `set` or `unchanged`: realm `register-id`'s browser flow is `register id face` |
| `face_script_http` | `200` means `https://register.<domain>/keycloak-face/register-id-face.js` loads |

## When to run it again

- **After any Keycloak restart.** A restart removes the copied jar. Login then fails because the flow's Face step has no provider. Run `face-login` again: it copies the jar back and leaves the flow as it is.
- **After a deploy that changed `FACE_LOGIN_REDEEM_SECRET`.** Routine upgrades keep the secret. If a new one was ever generated, `face-login` updates the face step's settings.

## If it fails

The summary names a fixed reason:

| Reason | What to do |
|---|---|
| `register_not_installed`, `register_id_realm_missing_deploy_first`, `face_login_secret_missing_deploy_first` | Deploy register-id v0.1.0 first (operation `deploy`). |
| `keycloak_pod_not_exactly_one` | Keycloak is restarting or scaled. Wait until one Keycloak pod is Running, then run it again. |
| `face_jar_checksum_mismatch` | The release file changed. Do not continue; check the release with the register-id team. |
| `face_jar_failed_to_deploy` | Keycloak tried the jar and rejected it (a `.failed` marker sits next to it). Check the Keycloak log for `register-id-face-login`; restarting Keycloak clears the marker and the jar, then run `face-login` again. |
| `face_provider_not_loaded` | Keycloak did not load the jar within 3 minutes. Ask an administrator to check the Keycloak log for `register-id-face-login` before retrying. |
| `keycloak_face_flow_has_other_steps` | Someone already built a flow called `register id face` by hand. Delete it or rename it in realm `register-id`, then run it again. |
| `face_login_set_but_script_unreachable` | Keycloak is ready, but the face script did not load from `register.<domain>`. Check the register-id pod with `status`. |

## Upgrading from an install before v0.1.0

An install before v0.1.0 kept register-id's login and admin clients in realm `mosip`, and its users there. Deploying v0.1.0 does three things to that install:

- It makes those clients in realm `register-id`. The old ones in `mosip` stay untouched, which is what lets `rollback` work. Delete them by hand once v0.1.0 is accepted.
- People who logged in before must enrol again, because the new realm has none of the old logins.
- On an environment with a public entry, the public listener still allows only the old `mosip` login paths until the entry is published again. Public login stops working in the meantime, and VPN access is not affected.

## After it succeeds

These are steps 5 and 6 of the guide, and people do them in the browser:

1. **First admin:** the first admin enrols at `https://register.<domain>`. A Keycloak admin then gives that UIN the realm role `admin`, in realm `register-id` → **Users** → the UIN → **Role Mappings**.
2. **Check:**
   - My ID asks for the UIN and then the camera.
   - **Staff** asks for the UIN and then the camera, and the Desk opens. With a public entry, test sign-in, sign-out, and login restart without the VPN after publishing the current IAM routes.
3. **Token lifespan:** a new realm uses Keycloak's default 5-minute access token. If people are logged out after about 5 minutes, set realm `register-id`'s **Realm Settings** → **Tokens** → **Access Token Lifespan** to match realm `mosip`.

## Installing the chart without the Kit

The Kit installs register-id's chart and fills in every setting, including `FACE_LOGIN_REDEEM_SECRET`. For a standalone Helm install, follow the pinned [deployment manual](https://github.com/mosip-asia/dpi-register-id/blob/5e0b3df5df1fc5d79a9b277b6a361b0a68d15074/docs/deployment-manual.md), and add a nonempty `FACE_LOGIN_REDEEM_SECRET` to the Secret named by `existingSecret`: the pod cannot start without that key.

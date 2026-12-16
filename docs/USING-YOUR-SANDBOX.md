# Using your sandbox after a successful deployment

[Setup from scratch](SETUP-FROM-SCRATCH.md) covers what you provide **before** you start a deployment. This page covers what you need **after** it finishes, in order to connect to the sandbox and sign in.

Who this is for: **deployer** (set up and runs the sandbox), **operator** (supports and debugs it) and **user** (signs in to the MOSIP portals). One person can be all three in a small setup.

## 1. What you need

| # | What you need | Who needs it | Why you need it | How to obtain |
|---|---|---|---|---|
| 1 | **Your VPN access** (WireGuard client, personal peer configuration, and working hostname resolution) | Users of private sites | Private sites require VPN and working hostname resolution; published Register ID/IAM browser routes do not. Never share the runner's peer with users. | Register your device and add the returned settings to your client by hand, after **every new deployment**: see [VPN details](#2-vpn-details). Keep your private key on your device. |
| 2 | **Sites and sign-ins** (full HTTPS address, purpose, audience and account for each site; see below) | Everyone | Find the right URL and sign-in for services enabled in your environment. | See [Sites and sign-ins](#4-sites-and-sign-ins). MOSIP application accounts are provisioned separately. |
| 3 | **Operator sign-ins** (Keycloak, Rancher, MinIO, Grafana) | Operator | Operators need separate accounts for the tools. Ordinary users do not. | Retrieve them to a file on your own computer: see [Operator sign-ins](#3-operator-sign-ins). |
| 4 | **HTTPS certificate trust** (only if your device does not trust it) | Everyone, if needed | The certificate must be valid for the site and trusted by your device. | A publicly trusted certificate needs no action on the device. The workflow prepares it during deploy. A private CA or self-signed certificate that you uploaded may require installing its trust certificate. |


## 2. VPN details

For a shareable walkthrough, see [Connect to Sandbox Kit with WireGuard VPN](https://github.com/mosip-asia/sandbox-kit/wiki/Connect-to-Sandbox-Kit-with-WireGuard-VPN).

Do this after every new deployment. Registering your key does not configure your device: you add the settings yourself.

1. In the WireGuard app, create a tunnel on your device (**Add Empty Tunnel** generates your keypair) or reuse the one you have. Copy its **public** key. Never share the private key.
2. A repository operator runs the workflow **Sandbox Kit personal VPN access** with operation `add`, your environment ID, your name and device as lowercase labels (they appear in the run log), and your public key. The operator sets the access duration in `access.personal_vpn_expiry_hours` in `sandbox-kit.config.json` (1 to 2160 hours, that is 90 days; see [VPN access duration](SETUP-FROM-SCRATCH.md#vpn-access-duration)).
3. Open the run summary. It shows your settings and when they expire.
4. In WireGuard, deactivate the tunnel and choose **Edit**. Keep your `PrivateKey` line, add the `Address` and `MTU` lines under it, add the whole `[Peer]` section, then save:

```
[Interface]
PrivateKey = <your existing line, unchanged>
Address = <from the summary>
MTU = <from the summary>

[Peer]
PublicKey = <from the summary>
Endpoint = <from the summary>
AllowedIPs = <from the summary>
PersistentKeepalive = 25
```

5. Activate the tunnel. A new empty tunnel with only a private key also shows as active but connects to nothing, so check that the app shows a recent handshake and that a site opens.

### Find the VPN workflow and its results

Open **Actions > Sandbox Kit personal VPN access > Run workflow**. Select an operation and enter your deployment ID, the name of your sandbox under `environments` in `sandbox-kit.config.json`. For example, if its name is `sandboxkit`, enter `sandboxkit`; use the name in your own config. After the run finishes, open the run and its **Summary**. For `add` and `replace`, the **VPN access** section contains a copyable WireGuard configuration and the expiry time; it does not contain your private key.

| Operation | Use it to | Additional fields |
|---|---|---|
| `add` | Register a device or extend the same device and key. | `person`, `device`, `public_key` |
| `replace` | Replace the key for a registered device. | `person`, `device`, `public_key` |
| `revoke` | Remove one device's access. | `person`, `device` |
| `revoke-environment` | Remove every personal peer for this deployment. | None |
| `list` | See registered devices, addresses and expiry times. | None |

`add` and `replace` first make sure the gateway's peer program matches the Kit's current version (an in-place update of one shared document, which takes a minute or two when it is needed). If that cannot be done, the run stops with `shared_base_stale` and registers nothing; ask the operator to look at the **Shared VPN document** job's log. `list` and `revoke` never wait for this.

The `person` field is a chosen label for the user; together with `device`, it identifies which peer to replace or revoke.

The labels and connection settings appear in the run summary and logs; repository readers can see them. Do not enter a private key in any workflow field. Share the summary with a user who cannot access the repository through a suitable separate channel.

| Summary setting | Where it goes in WireGuard |
|---|---|
| `Address`, `MTU` | Under `[Interface]`, alongside the existing `PrivateKey` |
| Server `PublicKey`, `Endpoint`, `AllowedIPs`, `PersistentKeepalive` | Under `[Peer]` |
| Expiry | Not a WireGuard field; use it to know when to extend access |

| When | What to do |
|---|---|
| New deployment, including after `destroy` | Destroy removes the environment's VPN peers after releasing it (best effort; a peer also expires on its own), and the new hosts have new addresses. Run `add` again and replace the settings. If `add` answers that the device already exists, use `replace` |
| Your access is about to expire | Run `add` again with the same key; replace the settings only if the summary differs |
| New key for a registered device | Run `replace` with the same name and device labels, then update that device |
| Another device | Run `add` with a new device label. One public key can be registered only once |
| Done with access | Run `revoke` |

## 3. Operator sign-ins

You need an AWS identity whose role is listed in `aws.store_reader_roles` of the config, a checkout of the same repository, and the chain ID from the orchestrator's `status` operation. In the commands below, replace `<deployment-id>` with your sandbox's name under `environments` in the config. For example, a sandbox named `sandboxkit` uses `--environment sandboxkit`; use the name in your own config, rather than the profile name `rdi-reference`.

```bash
export AWS_PROFILE=<your profile>
mkdir -p private
python3 scripts/operations/retrieve_credential.py --environment <deployment-id> --list
python3 scripts/operations/retrieve_credential.py --environment <deployment-id> --chain-id <chain-N> --site iam --output private/<new file>
```

| Site name | Account |
|---|---|
| `iam` | Keycloak `admin` |
| `iam-observ` | Observation Keycloak `admin` (`rdi-reference`) |
| `rancher` | Rancher `admin` (`rdi-reference`) |
| `minio` | Generated user (`rdi-reference`) |
| `grafana` | Grafana `admin` (`rdi-reference`) |

Use the current chain ID from `status`. Each credential file contains the site address, username and password, is readable only by you, and is never overwritten. Keep it private and delete it when finished. A new deployment generates new passwords.

## 4. Sites and sign-ins

For operators updating a retained deployment, see [Updating a running sandbox](UPDATING-RUNNING-SANDBOX.md). It explains the separate face-login setup and public-entry refresh workflows.

Addresses follow `https://<name>.<deployment-id>.<dns_suffix>`, plus any path. Find the deployment ID and the DNS suffix in `sandbox-kit.config.json`. "Intended in" means configured for that profile.

### Public access selection

VPN-only is the default. Omit `public_access` or use `"public_access": {"applications": []}`.

- Public access supports Full RDI and Hackathon. Both may select it; each run publishes only the environment it was started for.
- Select `register-id` and `iam` together: `"public_access": {"applications": ["register-id", "iam"]}`. Unknown, duplicate or partial selections are refused before provisioning.
- These names expose Register ID and IAM browser sign-in routes. The IAM admin console and other operator routes remain VPN-only.
- `deploy` installs Register ID if absent and publishes the selected entry after retaining verified workloads. `pause`/`destroy` remove it; `resume` republishes it according to retained publication intent.
- A publication failure retains the deployment and attempts entry cleanup. Inspect the failed stage before following the [entry refresh procedure](UPDATING-RUNNING-SANDBOX.md#publish-a-public-entry-change-on-a-running-deployment).
- Avoid other deployment/application runs while deploy is active; a competing run can block its application precheck.

**Private access to the published names**

- On each personal VPN device, apply the `register` and `iam` hosts-file entries from its VPN summary. The tunnel does not route DNS queries to a VPC resolver, so public DNS would otherwise still select the NLB and block private IAM admin paths.
- After Main support's address changes, register/replace the peer and update its routes and hosts entries.
- Inside the VPC, exact-name private hosted zones resolve the same two names to Main support's private IP. See [Networking](NETWORKING.md#3-dns-depends-on-where-the-request-starts).

**Adding or removing public access**

- **Add** it to an environment: select both applications on it and re-apply the required [bootstrap permissions](SETUP-FROM-SCRATCH.md#31-bootstrap-state-bucket-github-trust-and-roles) once. Missing grants are reported as `public_entry_permissions` during preflight. After that, switching between public environments needs only `destroy` and `deploy`.
- **Remove** it: destroy the environment or confirm its public entry is gone **before** removing its `public_access` selection.

Anyone able to publish an image to the allowed Register ID repository can supply code for its public routes. Review the selected image. Other environment names resolve to private support addresses and remain unreachable from the Internet.

By default, sites require your VPN connection ([VPN details](#2-vpn-details)). If public access is explicitly enabled, only the `register-id` and `iam` browser URLs are intended for use outside VPN; all other sites remain private. Sites not published publicly resolve through the configured environment DNS to private addresses. Personal VPN access reaches the web sites on HTTPS only; database and message broker ports stay closed.

| Site | Address (name, path) | Purpose | Intended in | Who | Username | Password | How to obtain |
|---|---|---|---|---|---|---|---|
| **Keycloak admin console** | `iam` (`/auth/admin/master/console/`) | Identity system administration | Both profiles | Operator | `admin` | Generated | [Operator sign-ins](#3-operator-sign-ins), site name `iam` |
| **MOSIP Admin portal** | `admin` (`/`) | MOSIP administration | `rdi-reference`; others only with the portals group on | MOSIP administrator | MOSIP username or email | MOSIP account password | Sign-in uses the `mosip` Keycloak realm. A MOSIP administrator provisions the account and its required roles or zone access. |
| **Pre-registration portal** | `prereg` (`/pre-registration-ui/`) | Citizen pre-registration | `rdi-reference`; others only with the portals group on | User | Email or phone number | One-time code | Enter an email or phone number and request a code. In the RDI test setup, email codes are available in the VPN-accessible test mail inbox (`smtp`). Phone delivery requires separate verification. |
| **Partner Management portal** | `pmp` | Partner and policy management | `rdi-reference` | Partner or administrator | MOSIP username or email | MOSIP account password | Sign-in uses the `mosip` Keycloak realm. A MOSIP administrator provisions the account and its required partner roles. |
| **Registration client downloads** | `regclient` (`/`) | Download the Windows registration client and test utility | `rdi-reference` | Operator | None | None | Open the page through the VPN and select the download. |
| **eSignet** (optional) | `esignet` | Sign-in with eSignet | Separate from retained `deploy` | User | Deployment-specific | Deployment-specific | Retained `deploy` currently supports configurations with eSignet off. |
| **MinIO console** | `minio` (`/`) | Object storage administration | `rdi-reference` | Operator | Generated | Generated | [Operator sign-ins](#3-operator-sign-ins), site name `minio` |
| **ActiveMQ console** | `activemq` (`/`) | Message broker administration | `rdi-reference` | Operator | Administrator-managed | Administrator-managed | The management interface requires authentication; the Kit does not generate its account. |
| **Kibana** (logs) | `kibana` (`/`) | Search the deployment's logs | `rdi-reference` | Operator | None | None | **No sign-in:** accessible to anyone connected to the VPN |
| **Kafka UI** | `kafka` (`/`) | View the Kafka cluster and topics | `rdi-reference` | Operator | None | None | **No sign-in:** accessible to anyone connected to the VPN |
| **Test mail inbox** (mock mail server) | `smtp` (`/`) | Shows the messages the deployment sends, one-time codes included | `rdi-reference`; selection profiles with OTP | Operator, tester | None | None | **No sign-in:** accessible to anyone connected to the VPN |
| **Rancher** | `rancher` (`/`) | Cluster management | `rdi-reference` | Operator | `admin` | Generated | [Operator sign-ins](#3-operator-sign-ins), site name `rancher` |
| **Observation Keycloak** | `iam-observ` | Sign-in system of the observation tools | `rdi-reference` | Operator | `admin` | Generated | [Operator sign-ins](#3-operator-sign-ins), site name `iam-observ` |
| **Grafana** | Access route to be established | Metrics dashboards | `rdi-reference` | Operator | `admin` | Generated | Anonymous read-only view is enabled. Retrieve the password from [Operator sign-ins](#3-operator-sign-ins), site name `grafana`. |

**Service connections (not browser sites).** Access depends on the service and is separate from portal sign-in.

| Service | Name in the Kit | Purpose | Who | Connection details | Credentials |
|---|---|---|---|---|---|
| **MOSIP API gateway** | `api` | MOSIP APIs for programs, not a page for people | Operator, integrators | HTTPS; authentication depends on the endpoint. | Obtain the appropriate client credentials and roles from a MOSIP administrator; the Kit does not document a general API credential. |
| **PostgreSQL** | `postgres` | Database | Operator | Direct database access through the personal VPN is intentionally blocked for security; personal peers are scoped to HTTPS web access. | Operator-managed access. |
| **Kafka brokers** | `kafka` | Event streaming | Operator | Direct broker access through the personal VPN is intentionally blocked for security; use the Kafka UI above to inspect topics. | Operator-managed access. |


MOSIP portal users need their own accounts and roles; Keycloak administration credentials are for the identity administrator.

A `deploy` keeps the environment available until you run `destroy`. See [Setup from scratch](SETUP-FROM-SCRATCH.md#6-deploy-and-run-the-lifecycle) for lifecycle operations.

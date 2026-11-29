# Using your sandbox after a successful deployment (work in progress)

[Setup from scratch](SETUP-FROM-SCRATCH.md) covers what you provide **before** you start a deployment. This page covers what you need **after** it finishes, in order to connect to the sandbox and sign in.

**Work in progress.** Cells marked TBC are still open.

Who this is for: **deployer** (set up and runs the sandbox), **operator** (supports and debugs it) and **user** (signs in to the MOSIP portals). One person can be all three in a small setup.

| # | What you need | Who needs it | Why you need it | How to obtain |
|---|---|---|---|---|
| 1 | **Your VPN access** (WireGuard client, personal peer configuration, and working hostname resolution) | Everyone | The sandbox is private; VPN and hostname resolution are both required to open its sites. Never share the runner's peer with users. | Register your device and add the returned settings to your client by hand, after **every new deployment**: see [How users receive VPN details](#how-users-receive-vpn-details). Keep your private key on your device. |
| 2 | **Sites and sign-ins** (full HTTPS address, purpose, audience and account for each site; see below) | Everyone | Find the right URL and sign-in for services enabled in your environment. | The deploy run's **Sites and sign-ins** summary lists each address, who it is for, and which pages loaded. MOSIP application accounts are provisioned separately. |
| 3 | **Operator sign-ins** (Keycloak, Rancher, MinIO, Grafana) | Operator | Operators need separate accounts for the tools. Ordinary users do not. | Retrieve them to a file on your own computer: see [Operator sign-ins](#operator-sign-ins). Shell and database access for people are not provided. |
| 4 | **HTTPS certificate trust** (only if your device does not trust it) | Everyone, if needed | The certificate must be valid for the site and trusted by your device. | A publicly trusted certificate needs no action on the device. The workflow prepares it during deploy. A private CA or self-signed certificate that you uploaded may require installing its trust certificate. |

> **Status of what this page describes (28 November 2026).** On one `rdi-reference` deployment, personal VPN `add`, `replace` and `revoke` worked from a user's device, the five stored operator sign-ins were retrieved, sign-in worked on both Keycloaks, Rancher and MinIO, and a pre-registration sign-in with a one-time code from the test mail inbox worked. Grafana, MOSIP portal accounts and other MOSIP functions were not tested. Nothing here has been verified on a deployment from a public repository.

### How users receive VPN details

Do this after every new deployment. Registering your key does not configure your device: you add the settings yourself.

1. In the WireGuard app, create a tunnel on your device (**Add Empty Tunnel** generates your keypair) or reuse the one you have. Copy its **public** key. Never share the private key.
2. A repository operator runs the workflow **Sandbox Kit personal VPN access** with operation `add`, your environment ID, your name and device as lowercase labels (they appear in the run log), and your public key. The operator sets the access duration in `access.personal_vpn_expiry_hours` in `sandbox-kit.config.json` (1 to 168 hours).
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

| When | What to do |
|---|---|
| New deployment, including after `destroy` | Destroy removes the environment's VPN peers after releasing it (best effort; a peer also expires on its own), and the new hosts have new addresses. Run `add` again and replace the settings. If `add` answers that the device already exists, use `replace` |
| Your access is about to expire | Run `add` again with the same key; replace the settings only if the summary differs |
| New key for a registered device | Run `replace` with the same name and device labels, then update that device |
| Another device | Run `add` with a new device label. One public key can be registered only once |
| Done with access | Run `revoke` |

### Operator sign-ins

You need an AWS identity whose role is listed in `aws.store_reader_roles` of the config, a checkout of the same repository, and the chain ID from the orchestrator's `status` operation.

```bash
export AWS_PROFILE=<your profile>
mkdir -p private
python3 scripts/operations/retrieve_credential.py --environment <environment> --list
python3 scripts/operations/retrieve_credential.py --environment <environment> --chain-id <chain-N> --site iam --output private/<new file>
```

| Site name | Account | Tested on a deployment |
|---|---|---|
| `iam` | Keycloak `admin` | Sign-in and a read |
| `iam-observ` | Observation Keycloak `admin` (`rdi-reference`) | Sign-in and a read |
| `rancher` | Rancher `admin` (`rdi-reference`) | Sign-in and a read |
| `minio` | Generated user (`rdi-reference`) | Sign-in and a read |
| `grafana` | Grafana `admin` (`rdi-reference`) | Retrieved only; no address of its own |

Use the current chain ID from `status`. Retrieval checks the active ownership record before and after reading; an old or released chain is refused when detected. The reader role needs access to the ownership record as well as the generation bundle. These checks are not atomic with a concurrent destroy. Fixed-path convenience copies can be stale after a failed publication. Each file holds the address, user name and password, is readable only by you, and is never overwritten. The password is never printed. Delete the files when you finish. A new deployment generates new passwords.

### Sites and sign-ins (item 2)

Addresses follow `https://<name>.<environment>.<dns_suffix>`, plus any path. "Intended in" means configured for that profile. "Tested" notes come from one `rdi-reference` deployment. No real passwords belong here.

**Every site needs your VPN connection** ([How users receive VPN details](#how-users-receive-vpn-details)), including the ones residents use. The site names resolve in public DNS to private addresses, and the only port open to the internet is the VPN gateway's. Personal VPN access reaches the web sites on HTTPS only; database and message broker ports stay closed.

| Site | Address (name, path) | Purpose | Intended in | Who | Username | Password | How to obtain |
|---|---|---|---|---|---|---|---|
| **Keycloak admin console** | `iam` (`/auth/admin/master/console/`) | Identity system administration | Both profiles | Operator | `admin` | Generated | [Operator sign-ins](#operator-sign-ins), site name `iam` |
| **MOSIP Admin portal** | `admin` (`/`) | MOSIP administration | `rdi-reference`; others only with the portals group on | User | Your MOSIP account and required role or zone mapping (TBC) | TBC | Ask an operator to provision your account; automation is unconfirmed. |
| **Pre-registration portal** | `prereg` (`/pre-registration-ui/`) | Citizen pre-registration | `rdi-reference`; others only with the portals group on | User | TBC | TBC | Confirm sign-in requirements from the deployed configuration and journey result. |
| **Partner Management portal** | `pmp` | Partner and policy management | `rdi-reference` | User | Your MOSIP account and required role or zone mapping (TBC) | TBC | Ask an operator to provision your account; automation is unconfirmed. |
| **eSignet** (optional) | `esignet` | Sign-in with eSignet | Only if turned on | User | TBC | TBC | Instructions require eSignet enabled and its journey validated. |
| **MinIO console** | `minio` (`/`) | Object storage administration | `rdi-reference` | Operator | Generated | Generated | [Operator sign-ins](#operator-sign-ins), site name `minio` |
| **ActiveMQ console** | `activemq` (`/`) | Message broker administration | `rdi-reference` | Operator | Not established | The Kit generates none | The page loads; its management interface refused an unauthenticated request |
| **Kibana** (logs) | `kibana` (`/`) | Search the deployment's logs | `rdi-reference` | Operator | None | None | **No sign-in:** opens for anyone connected to the VPN |
| **Kafka UI** | `kafka` (`/`) | View the Kafka cluster and topics | `rdi-reference` | Operator | None | None | **No sign-in:** opens for anyone connected to the VPN |
| **Test mail inbox** (mock mail server) | `smtp` (`/`) | Shows the messages the deployment sends, one-time codes included | `rdi-reference`; selection profiles with OTP also deploy the mock mail server (not checked) | Operator, tester | None | None | **No sign-in:** opens for anyone connected to the VPN |
| **Rancher** | `rancher` (`/`) | Cluster management | `rdi-reference` | Operator | `admin` | Generated | Protected store (item 3), site name `rancher` |
| **Observation Keycloak** | `iam-observ` | Sign-in system of the observation tools | `rdi-reference` | Operator | `admin` | Generated | Protected store (item 3), site name `iam-observ` |
| **Grafana** | no address of its own | Metrics dashboards | `rdi-reference` | Operator | `admin` | Generated | Anonymous read-only view is on. Password: protected store (item 3), site name `grafana`. How to reach it is not established |
| **Other MOSIP sites the Kit's host lists mention** (`resident`, `regclient`, `healthservices`, `compliance`, `injiweb`, `injiverify`) | the same names | Resident services, registration client download, and similar | Not confirmed as deployed | Not confirmed | TBC | TBC | TBC |

**Service connections (not browser sites).** These need a client tool, and the hostname, port and access path over the VPN are all unconfirmed until verified for a deployment.

| Service | Name in the Kit | Purpose | Who | Connection details | Credentials |
|---|---|---|---|---|---|
| **MOSIP API gateway** | `api` | MOSIP APIs for programs, not a page for people | Operator, integrators | HTTPS API; authentication TBC | TBC |
| **PostgreSQL** | `postgres` | Database | Operator | Port, database name and client tool TBC | TBC |
| **Kafka brokers** | `kafka` | Event streaming | Operator | Not reachable over personal VPN access; the Kafka UI is the web site above. Port and client tool TBC | TBC |


MOSIP account provisioning is unconfirmed. Keycloak admin access does not provide a MOSIP Admin or Partner Management account.

**What a successful deployment proves.** The run result shows that Keycloak admin sign-in worked over VPN and, where the profile deploys the portals (`rdi-reference`, or the portals group on), that the Admin and pre-registration pages loaded. It does not prove MOSIP portal sign-in or a complete registration journey. A `deploy` keeps the environment until you run `destroy` (see [Setup from scratch](SETUP-FROM-SCRATCH.md#6-deploy-and-run-the-lifecycle)).

## Update register-id without redeploying MOSIP

On a retained RDI deployment, **Sandbox Kit application update** can check, deploy or update, report status, and roll back register-id. Supply the registered environment and the current chain ID shown by the orchestrator's `status`. An optional SHA-256 image digest selects an image from the pinned register-id repository; an empty digest uses the pinned image. The workflow does not rebuild the RDI infrastructure.

The update refuses when another deployment or application update is running or waiting. If the environment is paused, resume it first. The update is currently specific to register-id, not a generic application installer. It creates the application's own namespace, routes, secrets and Keycloak clients. The application uses in-memory Redis, so drafts and sessions can be lost on restart, including pause and resume. Health checks do not prove enrolment or face authentication. This public workflow has offline tests but has not yet been exercised in a public fork.

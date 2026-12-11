# Access and logs: getting started

The tools on this page belong to the `rdi-reference` profile. The `hackathon-small` profile is intended to run fewer services on a much smaller compute footprint, so it leaves out the observation tools (Kibana, Rancher, Grafana, Kafka UI) and keeps its machines lean. See [Debugging on hackathon-small](#debugging-on-hackathon-small) for how to get the same answers there.

```mermaid
flowchart LR
    QUESTION["Investigate a problem"] --> RDI["RDI reference"]
    QUESTION --> SMALL["Hackathon-small"]
    RDI --> LOGS["Kibana or Rancher<br/>Pod logs and cluster view"]
    RDI --> METRICS["Rancher monitoring<br/>Metrics and alerts"]
    RDI --> EC2
    SMALL --> EC2["AWS EC2 console<br/>Machine logs and monitoring"]
    SMALL --> EVIDENCE["Failed verification or app repair<br/>Evidence in AWS store"]
    EVIDENCE --> READER["AWS administrator reads<br/>and shares relevant evidence"]
```

In the addresses, `<domain>` is `<deployment-name>.<dns_suffix>` from `sandbox-kit.config.json`.

## Public (no VPN)

Only when public access is enabled and published.

| What | Address |
| --- | --- |
| Register an ID, then **Prove** it with your face | `https://register.<domain>/` |

The reference ID number on the form must be 10 to 30 digits.

## Who gets what (for admins)

Give the lowest row that covers the job (least-privilege principle).

| Person | Public URL | VPN | GitHub repository | AWS | Passwords to hand over |
| --- | --- | --- | --- | --- | --- |
| **Participant** testing register and Prove | Yes | No | None | None | None |
| **App developer**: logs and API errors | Yes | Yes | None | None | None |
| **App developer who also needs Keycloak admin changes** (plug-in, realm, login flows) | Yes | Yes | None | None | None: an operator or infra admin makes the change |
| **App developer who redeploys the app themselves** | Yes | Yes | **Write** (see warning) | None | None |
| **Person who runs the sandbox**: deploy, destroy, app update, giving VPN access | Yes | Yes | Write | None | None |
| **Infra admin**: also needs Rancher, Grafana or Keycloak admin sign-ins | Yes | Yes | Write or Maintain | Administrator (today `OrganizationAccountAccessRole`) | Retrieved by themselves |
| **Account owner**: one-time setup, removal, repository settings | Yes | Yes | Admin | AWS administrator | Retrieved by themselves |

The public URL works only while public access is published.

```mermaid
flowchart LR
    PARTICIPANT["Participant"] -->|"Published public access"| REGISTER["Register and Prove"]
    DEVELOPER["Developer or operator"] -->|"Personal VPN"| TOOLS["Private web tools<br/>Kibana, Kafka UI and inbox"]
    DEVELOPER -->|"Personal VPN and sign-in"| RANCHER["Rancher<br/>Cluster view and monitoring"]
    ADMIN["AWS store reader"] -->|"Retrieve credentials"| RANCHER
```

### What each grant really allows

| Grant | Allows | Be aware |
| --- | --- | --- |
| VPN | Every operator web address of that environment | Kibana, Kafka UI and the test inbox have no sign-in, and Kibana can change log data. Rancher and the Keycloak admin console still ask for a password |
| GitHub Read or Triage | See code, docs, run summaries and logs | Cannot run workflows |
| GitHub Write or Maintain | Run **every** workflow, including destroy and VPN access (also for themselves), and change code | Treat as full control of the sandbox. There is no app-update-only permission |
| GitHub Admin | The above, plus secrets, settings and who has access | Does not give AWS access |
| AWS role that can read passwords | Retrieve the generated passwords. These are the roles named in `aws.store_reader_roles` in the config | The Kit creates no read-only role. The configured `OrganizationAccountAccessRole` is **full AWS administrator**, so give it only to AWS admins |
| Keycloak or Rancher `admin` password | Change anything in that tool | Shared account: actions cannot be traced to a person |

**Databases and queues:** PostgreSQL, Redis and the Kafka brokers stay private inside the cluster. A VPN peer reaches only the web tools, on port 443, so no role in the table above needs, or can get, direct access. Developers get the same answers from Kibana logs, Kafka UI and the API call lines. For anything else, ask an admin to run the query and share the result.

**VPN access without GitHub:** the person sends only their WireGuard **public** key. An operator runs **Sandbox Kit personal VPN access** for them and sends back the details. Revoke it when they finish.

**Named Keycloak accounts:** not needed for log search. A read-only Rancher or Grafana view through a personal observation Keycloak account has not been set up or checked, so it is not offered here.

## Operator tools (VPN required)

Connect first: [VPN details](USING-YOUR-SANDBOX.md#2-vpn-details).

| Tool | Address | Sign-in | Checked |
| --- | --- | --- | --- |
| Log search | `https://kibana.<domain>/app/dev_tools#/console` | None | Searches work |
| Cluster management, pod logs | `https://rancher.<domain>/` | See below | Sign-in, cluster view, pod logs |
| Kafka UI | `https://kafka.<domain>/` | None | Shows the cluster online |
| Test mail and SMS inbox | `https://smtp.<domain>/` | None | Page loads |

> Kibana, Kafka UI and the inbox have **no sign-in**. Anyone on the VPN can read them, logs can contain ID numbers, and the Kibana console can also change or delete log data. Give VPN access only to people you trust with that.

### Rancher sign-in

Rancher has two sign-ins with **different passwords**. Both use the user `admin`.

| On the Rancher sign-in page | Password to retrieve |
| --- | --- |
| **Log in with Local User** (full administrator) | `--site rancher` |
| **Use a Keycloak user** (may have fewer permissions) | `--site iam-observ` |

```bash
AWS_PROFILE=<your profile> python3 scripts/operations/retrieve_credential.py \
  --environment <deployment-name> --chain-id <chain-N> --site iam-observ --output private/<new file>
```

You need a role allowed to read the store, and the chain ID from `status`: see [Operator sign-ins](USING-YOUR-SANDBOX.md#3-operator-sign-ins). Delete the file when finished.

## Searching logs

Logs from the main cluster's containers, including one line for each service-to-service API call (time, method, path, status, duration). **Kept for 3 days.**

Use **Dev Tools**, not Discover: Discover currently fails with a scripted field error.

```
GET logstash-*/_search
{ "size": 50, "sort": [{"@timestamp": "desc"}],
  "query": { "query_string": { "query": "\"<error reference>\"" } } }
```

Other useful queries:

| To find | Query |
| --- | --- |
| Errors in the ID Repository | `kubernetes.namespace_name:idrepo AND ERROR` |
| Identity calls made by register-id | `kubernetes.namespace_name:register-id AND "/idrepository/v1/identity"` |

From a terminal:

```bash
curl -s -X POST 'https://kibana.<domain>/api/console/proxy?path=logstash-*/_search&method=POST' \
  -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -d '{"size":20,"query":{"query_string":{"query":"\"<error reference>\""}}}' | python3 -m json.tool
```

## For developers: logs with VPN only

No AWS access or Rancher password is needed. Rancher always asks for a password, so use Kibana.

1. Get your own VPN access: send your WireGuard public key to whoever manages the sandbox. Who should get what: [Who gets what](#who-gets-what-for-admins).
2. Open `https://kibana.<domain>/app/dev_tools#/console`.
3. Paste the request below, put a query from the table in place of `QUERY`, and press &#9654;.

```
GET logstash-*/_search
{
  "size": 50,
  "sort": [{ "@timestamp": "desc" }],
  "_source": ["@timestamp", "log", "message", "kubernetes.container_name"],
  "query": { "query_string": { "query": "QUERY" } }
}
```

The queries below are written ready to paste: keep each `\"` as it is.

| To find | Query |
| --- | --- |
| Register app errors and warnings | `kubernetes.namespace_name:register-id AND kubernetes.container_name:register-id AND (ERROR OR WARNING)` |
| Register app log without health checks | `kubernetes.namespace_name:register-id AND kubernetes.container_name:register-id AND NOT \"/health\" AND NOT \"/ready\"` |
| API calls with status and duration, including calls to MOSIP | `kubernetes.namespace_name:register-id AND kubernetes.container_name:istio-proxy AND \"HTTP/1.1\"` |
| Keycloak server log | `kubernetes.namespace_name:keycloak AND kubernetes.container_name.keyword:keycloak` |
| Keycloak errors, warnings and failed logins | `kubernetes.namespace_name:keycloak AND kubernetes.container_name.keyword:keycloak AND (ERROR OR WARN OR Exception)` |
| One failure shown on the app's screen | `kubernetes.namespace_name:register-id AND \"<error reference>\"` |

Run only `GET` searches: the console can also change and delete data.

### Keycloak plug-ins

A plug-in runs inside the Keycloak server, so its log lines and stack traces are expected in the Keycloak server log; search for its package or class name. This has not been checked with a custom plug-in.

VPN access alone does not install a plug-in, restart Keycloak or change realms and login flows. Develop against a local Keycloak of the same version (16.1.1), then ask an administrator to install it.

## In Rancher

Rancher shows two clusters: `<deployment-name>` runs MOSIP, and `local` runs Rancher itself.

**Using kubectl:** The Kit uses `kubectl` inside its workflows, but direct access to the Kubernetes API from a personal VPN peer is not part of the documented access path. For `rdi-reference`, use Rancher over the VPN to inspect workloads, events and pod logs, or Kibana to search logs. Rancher-proxied `kubectl` access has not been verified here. For `hackathon-small`, Rancher is not installed; use the diagnostic options below.

| To see | Where |
| --- | --- |
| Nodes, workloads, events | Open the `<deployment-name>` cluster |
| Live logs of a pod | **Workloads > Pods** > the pod's menu (&#8942;) > **View Logs**. Pick the container; logs can be followed or downloaded |

The same menu can open a shell, edit and delete. A full administrator can change anything here.

## Metrics, dashboards and alerts

These have no address of their own; they open through Rancher, so **sign in to Rancher first**. Take `<cluster-id>` (like `c-xxxxx`) from the browser address after opening the `<deployment-name>` cluster. It changes with each deployment.

`<base>` = `https://rancher.<domain>/k8s/clusters/<cluster-id>/api/v1/namespaces/cattle-monitoring-system/services`

| Tool | Address | Use it for |
| --- | --- | --- |
| Grafana | `<base>/http:rancher-monitoring-grafana:80/proxy/` | Dashboards. Start with **Rancher / Cluster (Nodes)**: CPU, load, memory, disk, network per node. Also per namespace, pod, workload and etcd |
| Prometheus | `<base>/http:rancher-monitoring-prometheus:9090/proxy/graph` | Querying metrics. Keeps 10 days (or 50 GiB) |
| Alertmanager | `<base>/http:rancher-monitoring-alertmanager:9093/proxy/` | Alerts currently firing |

Some alerts fire on a working sandbox, including `etcdMembersDown` and `etcdInsufficientMembers`: Prometheus cannot collect the etcd and scheduler metrics. Treat that as the likely cause, not a confirmed one.

## Debugging on hackathon-small

The same questions, answered for each profile. Where a cell says "same", use the `rdi-reference` method.

| What you want | RDI full (`rdi-reference`) | `hackathon-small` |
| --- | --- | --- |
| Boot log of a machine | AWS console > EC2 > the instance > **Monitor and troubleshoot > Get system log** | Same |
| CPU, network and disk graphs of a machine | Grafana **Rancher / Cluster (Nodes)** dashboard, or AWS console > EC2 > **Monitoring** | AWS console > EC2 > the instance > **Monitoring** |
| System journal of a machine (RKE2, nginx, PostgreSQL, NFS, out-of-memory messages) | The routing diagnostic that a deploy runs by itself when its verification fails (there is no option to ask for it): fixed read-only reads, masked in the run log and kept in the chain's evidence in the AWS store. A standalone `verify` (and the verification that follows a `resume`) runs the same diagnostic when it fails, and keeps it under its own run in the evidence. A failed `pause` or `resume` apply does not, so a cluster that goes bad in between leaves no journal behind unless a verification runs | Same: see below |
| Logs of an application pod | Kibana Dev Tools, or Rancher > pod > **View Logs** | When a register app install, update or rollback fails or leaves the app unhealthy, the run saves a set of files to the chain's evidence (`app/repair/<n>` in the AWS S3 store): app log (last 500 lines), previous container log, Redis log, pod description, events and a workload dump. An AWS administrator can read and share this evidence with the developer |
| Sign-in problems | Keycloak admin console **Events** | Same |

**Not part of `hackathon-small`:** Kibana (log search), Rancher (cluster view, pod logs and shell), Grafana, Prometheus and Alertmanager (dashboards, metrics, alerts), the Observation Keycloak, and Kafka UI. Logs of its pods are not collected centrally, and there is no cluster-wide search.

**When the environment was healthy and later stops answering** (for example `register` and `iam` return `502 Bad Gateway`, and the orchestrator `verify` fails with `Workloads did not converge`): the run log of a public repository shows facts only, so it names workloads that are Running but not Ready without saying why, and the line is cut. What an administrator can read from outside, without touching the hosts:

- `status` shows the deployment and its power state. It does not check application health.
- The EC2 system log and EC2 monitoring (CPU, network) of the two hosts, and their status checks. A cluster that is wrong but whose hosts are healthy looks like steady CPU on the control node with passing status checks.
- A personal VPN peer reaches only the support host on TCP 443. A request through it to `https://<name>.<domain>/` tells the two failures apart: an nginx `502 Bad Gateway` means the proxy on the support host cannot reach the cluster ingress behind it. The environment hosts are not managed by SSM and a personal peer cannot reach the control node, so pod events, container states and kubelet or RKE2 logs are not readable this way.
- A failed verification keeps its logs and findings in the chain's evidence in the AWS store, under `mosip/verify-diagnostics/<attempt>/<run id>-<run attempt>/`: its own location for every run, so a repeated `verify` cannot collide with the first verification's evidence (`mosip/verify/<attempt>/`) or with an earlier failure. A failed standalone `verify` also runs the routing diagnostic, kept under `vpn-journey/net-diagnostics/1/<run id>-<run attempt>/`. If a retention itself fails, the run log shows only `OutputFailure`.

The VPN-based steps above need a running shared gateway: it is stopped while no environment is deployed (see Teardown and Destroy), and the control workflow starts it again.

For `hackathon-small`, an AWS administrator reads the evidence from the AWS store and shares what the developer needs. A small read-only workflow that prints a machine's journal, or the app's `diagnose` collection, on request would make this self-service; both reuse code the Kit already has.

## Good to know

- **Following one request across services:** the per-call lines in Kibana (method, path, status, duration) show each hop. A tracing tool such as Jaeger or Kiali is not part of the sandbox.
- **Rancher (`local`) cluster:** monitoring and log search cover the MOSIP cluster.
- **Machine access:** personal VPN access is for the web tools over HTTPS. For machine-level detail, use the options in [Debugging on hackathon-small](#debugging-on-hackathon-small).

## Machine usage without VPN

AWS console > EC2 > the instance > **Monitoring** shows CPU and network.

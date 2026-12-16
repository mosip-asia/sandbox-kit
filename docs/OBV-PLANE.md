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
| **Infra admin**: also needs Rancher, Grafana or Keycloak admin sign-ins | Yes | Yes | Write or Maintain | Configured store-reader role; administrator for infrastructure changes | Retrieved by themselves |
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
| AWS role that can read passwords | Retrieve the generated passwords. These are the roles named in `aws.store_reader_roles` in the config | The Kit creates no dedicated read-only reader role. If you configure `OrganizationAccountAccessRole`, it is a full administrator role and should be given only to AWS admins |
| Keycloak or Rancher `admin` password | Change anything in that tool | Shared account: actions cannot be traced to a person |

**Databases and queues:** PostgreSQL, Redis and the Kafka brokers stay private inside the cluster. A VPN peer reaches only the web tools, on port 443, so no role in the table above needs, or can get, direct access. Developers get the same answers from Kibana logs, Kafka UI and the API call lines. For anything else, ask an admin to run the query and share the result.

**VPN access without GitHub:** the person sends only their WireGuard **public** key. An operator runs **Sandbox Kit personal VPN access** for them and sends back the details. Revoke it when they finish.

**Named Keycloak accounts:** not needed for log search. This guide covers generated operator credentials; configure named accounts and their roles separately.

## Operator tools (VPN required)

Connect first: [VPN details](USING-YOUR-SANDBOX.md#2-vpn-details).

| Tool | Address | Sign-in |
| --- | --- | --- |
| Log search | `https://kibana.<domain>/app/dev_tools#/console` | None |
| Cluster management, pod logs | `https://rancher.<domain>/` | See below |
| Kafka UI | `https://kafka.<domain>/` | None |
| Test mail and SMS inbox | `https://smtp.<domain>/` | None |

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

Use **Dev Tools** for the queries below. If Discover reports a scripted-field error, use Dev Tools instead.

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

A plug-in runs inside Keycloak; search its server log for the package or class name. VPN access alone cannot install plug-ins or change login flows. Use the documented [Register ID face-login setup](UPDATING-RUNNING-SANDBOX.md#after-a-fresh-deploy-set-up-face-login) for its supported provider. Other plug-ins require a version-compatible build and administrator review.

## In Rancher

Rancher shows two clusters: `<deployment-name>` runs MOSIP, and `local` runs Rancher itself.

**Using kubectl:** The Kit uses `kubectl` inside its workflows, but direct access to the Kubernetes API from a personal VPN peer is not part of the documented access path. For `rdi-reference`, use Rancher over the VPN to inspect workloads, events and pod logs, or Kibana to search logs. For `hackathon-small`, Rancher is not installed; use the diagnostic options below.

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

If `etcdMembersDown` or `etcdInsufficientMembers` fires, check Prometheus scrape targets and etcd/scheduler metrics before diagnosing a cluster failure.

### Node alerts to Slack or Discord (optional)

Off by default, `rdi-reference` only. To be told when a node stops responding:

1. Create an incoming webhook in Slack (address starts with `https://hooks.slack.com/services/`), or a channel webhook in Discord.
2. Save its address as a repository secret: `gh secret set KIT_NODE_ALERT_WEBHOOK_URL -R <owner>/<repository>`.
3. Run `deploy`. Its last job posts a test message to the channel and turns the alerts on.

- **What is sent:** a node not ready or unreachable for 15 minutes, or repeatedly changing state, and a message when it recovers. Other alerts stay in Alertmanager.
- **Covers** the MOSIP cluster only. Alertmanager runs inside it, so it cannot report the loss of its own node or of the whole cluster.
- **Set the secret before you deploy.** It is read only during `deploy`, and a deploy cannot be re-run. Adding or changing it later needs `destroy` and a new `deploy`.
- If the job fails, for example on a mistyped address, the deployment stays up without alerts.
- To stop the messages, delete the webhook in Slack or Discord.

## Debugging on hackathon-small

The same questions, answered for each profile. Where a cell says "same", use the `rdi-reference` method.

| What you want | RDI full (`rdi-reference`) | `hackathon-small` |
| --- | --- | --- |
| Boot log of a machine | AWS console > EC2 > the instance > **Monitor and troubleshoot > Get system log** | Same |
| CPU, network and disk graphs of a machine | Grafana **Rancher / Cluster (Nodes)** dashboard, or AWS console > EC2 > **Monitoring** | AWS console > EC2 > the instance > **Monitoring** |
| System journal (RKE2, nginx, PostgreSQL, NFS, memory errors) | A failed deploy verification, standalone `verify` or resume verification triggers a read-only routing diagnostic, retained in the protected store. Failed pause/resume apply alone does not collect it. | Same; see below |
| Application pod logs | Kibana Dev Tools, or Rancher > pod > **View Logs** | Failed or unhealthy Register ID changes retain app/Redis logs, pod description, events and workload details under `app/repair/<n>`. An authorized AWS operator retrieves them. |
| Sign-in problems | Keycloak admin console **Events** | Same |

**Not part of `hackathon-small`:** Kibana (log search), Rancher (cluster view, pod logs and shell), Grafana, Prometheus and Alertmanager (dashboards, metrics, alerts), the Observation Keycloak, and Kafka UI. Logs of its pods are not collected centrally, and there is no cluster-wide search.

**If sites return `502 Bad Gateway` or verification reports `Workloads did not converge`, check:**

- `status` shows the deployment and its power state. It does not check application health.
- EC2 system logs, status checks and monitoring for both hosts. Healthy EC2 status does not establish Kubernetes or application health.
- Private HTTPS on the support host. An nginx `502` indicates a failure reaching its upstream; inspect workload/ingress health next. Personal peers cannot reach the control node, and environment hosts are not managed through SSM.
- Protected diagnostics: verification output is under `mosip/verify-diagnostics/<attempt>/<run id>-<run attempt>/`; standalone routing diagnostics use `vpn-journey/net-diagnostics/1/<run id>-<run attempt>/`. Each run has a separate location. `OutputFailure` means diagnostic retention itself failed.

The VPN-based steps above need a running shared gateway: it is stopped while no environment is deployed (see Teardown and Destroy), and the control workflow starts it again.

For `hackathon-small`, an authorized AWS operator retrieves the retained diagnostics and shares the relevant output with the developer. An on-demand journal or app-diagnostic workflow is not part of the public operator interface.

## Good to know

- **Following one request across services:** the per-call lines in Kibana (method, path, status, duration) show each hop. A tracing tool such as Jaeger or Kiali is not part of the sandbox.
- **Rancher (`local`) cluster:** monitoring and log search cover the MOSIP cluster.
- **Machine access:** personal VPN access is for the web tools over HTTPS. For machine-level detail, use the options in [Debugging on hackathon-small](#debugging-on-hackathon-small).

## Machine usage without VPN

AWS console > EC2 > the instance > **Monitoring** shows CPU and network.

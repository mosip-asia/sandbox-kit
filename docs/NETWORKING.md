# Networking: public entry and VPN access

Use this guide to trace a request, locate the code that owns each hop, and decide which workflow applies a networking change. Addresses and host counts come from your `sandbox-kit.config.json`, deployed inventory and workflow summaries. The diagrams describe the implemented topology, not a live inventory of a particular AWS account.

`<domain>` means `<environment-id>.<dns_suffix>`. Both profiles use the same public-entry design. Full RDI also has a separate observability/management stack; Hackathon does not.

## 1. Public HTTPS entry

**Private by default:** public access is optional and selects `register-id` and `iam` together. The public entry exposes approved Register ID routes and IAM browser sign-in routes. It does not expose the IAM admin console or all MOSIP services.

```mermaid
flowchart TB
    Browser["Browser on the Internet<br/>No VPN required"]
    PublicDNS["Route 53 public DNS<br/>register.&lt;domain&gt; / iam.&lt;domain&gt;"]
    Browser -.->|"DNS query"| PublicDNS

    subgraph VPC["AWS VPC"]
        direction TB
        subgraph PublicSubnet["Public subnets: Internet Gateway route"]
            NLB["Internet-facing Network Load Balancer<br/>TCP listener :443 + entry security group<br/>TCP health check on target :8443"]
        end
        PrivateDNS["VPC-associated private Route 53 zones<br/>One exact-name zone per published hostname<br/>A records point to Main support private IP"]
        Internal["VPC-internal client"]
        subgraph PrivateSubnet["Private environment subnet: hosts have no public IPv4"]
            subgraph MainSupport["Main support EC2 host"]
                PublicNGINX["Dedicated NGINX listener :8443<br/>TLS termination + host/path/method allowlist<br/>Target security group accepts entry SG only"]
                PrivateNGINX["Private NGINX HTTPS listener :443<br/>Separate operator/private access path"]
            end
            subgraph MainCluster["Existing main Kubernetes nodes"]
                Ingress["Istio internal ingress<br/>NodePort upstreams"]
                Register["Register ID Service and pods<br/>register-id namespace"]
                Keycloak["Keycloak Service and pod<br/>Browser login in register-id realm"]
                Ingress --> Register
                Ingress --> Keycloak
            end
        end
        Internal -.->|"VPC DNS lookup"| PrivateDNS
        PrivateDNS -.->|"Answer: private support IP"| Internal
        Internal -->|"HTTPS :443"| PrivateNGINX
        PublicNGINX -->|"HTTP: myInternalIngressUpstream"| Ingress
        PrivateNGINX -->|"HTTP ingress upstream"| Ingress
    end

    PublicDNS -.->|"Public A aliases point here"| NLB
    Browser -->|"HTTPS on TCP :443"| NLB
    NLB -->|"TCP :8443; TLS passes through"| PublicNGINX
```

Solid arrows show traffic. Dashed arrows show name resolution or the DNS target relationship. DNS is not an HTTP proxy. Internet Gateway and NAT resources are explained below rather than drawn as extra application hops.

| Component | What it does | Code to inspect |
| --- | --- | --- |
| Public DNS | Publishes only the exact `register` and `iam` A aliases for the public entry. Other environment DNS records can contain private addresses. | [Public-entry module](../terraform/modules/public-entry/main.tf), [machines layer](../terraform/layers/machines/main.tf) |
| Public NLB | Uses public subnets and IPv4. TCP :443 forwards to Main support as an **instance target on :8443**. TLS is not terminated at the NLB. Cross-zone load balancing does not add extra application targets. | [Public-entry module](../terraform/modules/public-entry/main.tf) |
| Entry and target security groups | Published ingress permits TCP :443. NLB egress is restricted to Main support's private IP on :8443; the target ingress references the NLB's entry security group. The preparation stage keeps ordinary public :443 ingress closed until publication. | [Public-entry module](../terraform/modules/public-entry/main.tf) |
| Main support public listener | Terminates TLS on its private IP at :8443. Checks hostname/SNI and allowed paths/methods, rejects unapproved requests, and forwards approved requests to internal ingress. | [Route policy](../scripts/operations/public_access_routes.py), [listener installation and verification](../scripts/operations/reference_capacity.py) |
| Main support private listener | Keeps :443 separate from public :8443. Supports the private web/operator path; it does not inherit the public route allowlist. | [RDI host rendering](../scripts/operations/reference_host.py), [selection-profile host rendering](../scripts/operations/profile_host.py), [NGINX template](../terraform/upstream/infra-foundation/nginx/mosip/nginx.conf.sample) |
| Kubernetes and Istio | Route the forwarded hostname/path to app Services and pods. The NLB target is Main support, not a pod or the whole Kubernetes cluster. | [NGINX template](../terraform/upstream/infra-foundation/nginx/mosip/nginx.conf.sample), [app integration tool](../scripts/diagnostics/app_register_id.py) |
| VPC private DNS | While published, creates an exact-name private hosted zone for each public hostname. Inside the associated VPC these names resolve to Main support's private IP, not the public NLB. These zones do not shadow the entire environment domain. | [Private zones and records](../terraform/modules/public-entry/main.tf), [publication DNS checks](../scripts/operations/reference_capacity.py) |

The public NLB's TCP health check proves a socket accepts a connection. Publication also performs route and private-access probes. Neither replaces testing a real sign-in, staff role checks, logout, or face login.

## 2. VPN and private access

The WireGuard gateway is a different EC2 instance from Main support. It has its own Elastic IP and a dedicated runner peer. Personal peers and the runner peer have different forwarding rules.

```mermaid
flowchart TB
    Device["Person's device<br/>Local private key + registered public key"]
    Runner["GitHub Actions runner<br/>Dedicated KIT_WIREGUARD_CONFIG peer"]
    External["Internet package/image endpoints"]

    subgraph VPC["Shared AWS VPC"]
        direction TB
        subgraph PublicSubnet["Public subnet: default route to Internet Gateway"]
            subgraph Gateway["WireGuard EC2 gateway + its Elastic IP"]
                WG["wg0 encrypted UDP endpoint<br/>network.udp_port; shipped value 51820"]
                PersonalRules["Personal peer filters<br/>Selected web-host /32 destinations<br/>TCP :443 only; masquerade allowed traffic"]
                RunnerRules["Dedicated runner forwarding<br/>VPC network destinations<br/>Separate runner source address"]
                WG -->|"Personal peer address"| PersonalRules
                WG -->|"Runner peer address"| RunnerRules
            end
            NAT["Separate public NAT Gateway + its own Elastic IP<br/>Outbound egress when enabled"]
        end
        subgraph PrivateSubnet["Private environment subnet: no public host IPv4"]
            MainSupport["Main support EC2<br/>Private NGINX :443"]
            MainIngress["Main cluster ingress<br/>Istio -> MOSIP / Register ID"]
            AdminTargets["Private host / cluster management endpoints<br/>SSH, Kubernetes and installer traffic as needed"]
            subgraph RDIOnly["Full RDI only"]
                ObsSupport["Observability support EC2<br/>Private web listener :443"]
                ObsCluster["Observability / management cluster<br/>Rancher and dashboards"]
            end
            MainSupport --> MainIngress
            ObsSupport --> ObsCluster
        end
        PersonalRules -->|"HTTPS :443"| MainSupport
        PersonalRules -->|"HTTPS :443; Full RDI"| ObsSupport
        RunnerRules -->|"Private routing; host/cluster credentials still required"| AdminTargets
        RunnerRules -->|"Installation and web verification"| MainSupport
        RunnerRules -->|"Full RDI verification"| ObsSupport
        AdminTargets -->|"Private route table: default outbound route"| NAT
    end

    Device -->|"WireGuard UDP tunnel"| WG
    Runner -->|"Separate WireGuard UDP tunnel"| WG
    NAT -->|"Outbound connections through Internet Gateway"| External
```

`AdminTargets` groups the management endpoints on the deployed hosts; it is not an extra VM. The personal VPN is split access to the selected web hosts, not a general tunnel to all VPC services. The NAT Gateway does not terminate WireGuard and is not a public application ingress.

| Component | What to know | Code to inspect |
| --- | --- | --- |
| VPC, subnets and route tables | Shared networking outlives a deployment. Public subnet routes use the Internet Gateway. Machines are placed in the configured private subnet with public IPv4 disabled. | [Shared access](../terraform/modules/shared-access/main.tf), [machines placement](../terraform/layers/machines/main.tf) |
| WireGuard EC2 and Elastic IP | The public UDP endpoint stays stable across supported gateway stop/start. The gateway's disk and peer keys are retained. Its Elastic IP is distinct from the NAT Gateway's Elastic IP. | [Gateway resources](../terraform/modules/shared-access/main.tf), [gateway lifecycle](../scripts/operations/shared_gateway.py) |
| Personal peer | `add`/`replace` derives the current web-host private IPs from environment inventory. `AllowedIPs` contains those /32 routes. Gateway rules restrict traffic to those hosts on TCP :443. Registration does not establish a local tunnel or grant site login. | [Peer workflow](../.github/workflows/sandbox-kit-personal-vpn.yml), [peer selection/summary](../scripts/operations/vpn_access.py), [gateway rules](../scripts/operations/vpn_gateway_peers.py) |
| Runner peer | Configured at gateway bootstrap and exported as the runner secret. Its forwarding rule permits its dedicated source address to reach the VPC network for automation. AWS API authorization still uses separate OIDC/IAM credentials; SSH and Kubernetes operations also need their own credentials. | [Gateway bootstrap](../terraform/modules/shared-access/wireguard-user-data.sh.tftpl), [runner AWS access](RUNNER-AWS-ACCESS.md) |
| Main support | The private web front door for both profiles. Personal VPN users reach its :443 listener. The separately exposed public listener is :8443. | [Host rendering](../scripts/operations/reference_host.py), [profile host rendering](../scripts/operations/profile_host.py) |
| Observability support | A second allowed web host on Full RDI. Routes operator/management sites to that profile's separate stack. Hackathon omits it. | [Peer destination selection](../scripts/operations/vpn_access.py), [observation NGINX template](../terraform/upstream/infra-foundation/nginx/observation/nginx.conf.sample) |
| Shared NAT Gateway | Gives private nodes outbound Internet access when egress is enabled. The current module uses one gateway, so it is not zone-independent egress. Stopping deployment hosts or WireGuard does not stop NAT billing. | [Shared egress](../terraform/modules/shared-egress/main.tf), [shared-base composition](../terraform/layers/shared-base/main.tf) |

## 3. DNS depends on where the request starts

| Client / name | Resolution and path |
| --- | --- |
| Internet browser, published `register` / `iam` | Public alias -> NLB :443 -> Main support :8443 -> ingress. |
| VPC-internal client, published `register` / `iam` | VPC-associated private zone -> Main support private IP, normally HTTPS :443. |
| Personal VPN device, published `register` / `iam` | Apply the **hosts-file entries from that device's VPN summary** to reach Main support privately on :443. Without them, ordinary public DNS still selects the NLB, even with a connected VPN. |
| Personal VPN device, other configured web sites | Environment DNS supplies a private support IP; the peer route and gateway filter must allow that destination. `iam-observ` / `rancher` use the observability support host on Full RDI. |
| Workflow runner private probes / app update | Tools use the retained support inventory and explicit private-name overrides. A successful overridden probe is not proof that an ordinary laptop resolves the names privately. |

Personal peers do **not** forward DNS queries to the VPC resolver. Exact-name private zones help VPC services; they do not automatically change DNS on a connected laptop. After rebuilding the deployment, use `add` or `replace` and update the returned WireGuard routes and hosts entries because support IPs can change.

## 4. Ports and boundaries

| Path | Port / behavior |
| --- | --- |
| Internet -> public NLB | TCP :443 only when published. |
| NLB -> Main support public listener | TCP :8443; TLS terminates at NGINX. |
| NGINX -> main internal ingress | HTTP to rendered ingress NodePort upstreams; inspect the generated configuration rather than guessing a fixed NodePort. |
| Device / runner -> WireGuard gateway | Configured UDP port, shipped as 51820. |
| Personal peer -> selected web hosts | TCP :443 only. Database/broker ports and direct SSH/Kubernetes API access are excluded. |
| Runner -> private administration targets | The job's required private routes and ports, using host/cluster credentials. The host rendering also handles Kubernetes/RKE2 management ports :6443/:9345. These are not personal VPN grants. |
| Private nodes -> Internet | Outbound route through the separate NAT Gateway when configured. |

## 5. Find the failing hop

| Symptom | Check first | Likely next action |
| --- | --- | --- |
| Public hostname is absent or resolves privately | Public aliases and orchestrator `status`; whether entry publication completed and remains selected. | Inspect the publish stage before changing DNS manually. Private addresses in other environment records are expected. |
| Public connection times out | NLB :443 ingress, listener, target attachment/health, target SG :8443 and Main support state. | Fix the failed publication/host condition, then use the documented workflow. A green TCP target does not prove app health. |
| Public request returns 404 but private access works | Exact hostname, path and HTTP method in `public_access_routes.py`. IAM admin paths are intentionally blocked. | For an intended new route, review the allowlist and matching probes. A Register ID `/admin` route is app-specific and must not be confused with the IAM admin console. |
| Logout or login restart returns 404 | Public IAM allowlist for the `register-id` realm's logout/restart endpoints, and whether the updated entry policy was actually published. | Refresh the retained entry using `verify` + `retry_public_entry`, then test a real browser sign-in/logout flow. A code push alone does not update NGINX. |
| NGINX reaches the cluster but returns an upstream error | Service/pod readiness, Istio Gateway/VirtualService and the rendered internal ingress upstream. | Use workload verification and relevant application status, rather than broadening public routes. |
| TLS or redirect hostname is wrong | Requested hostname/SNI, certificate names, app callbacks and the IAM frontend URL. | Keep the intended hostname when testing a private IP; fix the corresponding certificate or application configuration. |
| VPN shows active but nothing loads | Recent handshake, current endpoint, peer expiry, current /32 destinations, gateway and support-host state. | An empty/local tunnel alone is insufficient. Use the current VPN summary; `list` checks registration, not browser reachability. |
| Public app opens through VPN, but IAM admin remains blocked | The device's hosts-file entries for `register` and `iam`. | Apply the entries from the current VPN summary so private :443 is used instead of public :8443. |
| Sites stop working after rebuild | Old support private IPs in WireGuard routes or hosts entries. | Register/replace the peer and update both settings on that device. |
| `shared_base_stale` or `not_branch_head` during peer registration | Shared-document reconciliation and the configured branch head. | Inspect the document job; dispatch from the current head after resolving the reported cause. |
| Private node downloads fail, but VPN works | NAT Gateway, its EIP and private default route, plus DNS/host readiness. | Investigate outbound egress separately from the VPN and public NLB. |
| Destroy completes but gateway cleanup fails | `gateway_address_mismatch`, an active deployment or a competing deploy. | Read the exact cleanup result. Gateway stop deliberately refuses if its own EIP is not attached or continued use cannot be excluded. |

For a hostname-preserving **read-only** check from the relevant client, substitute values from your own run summary:

```bash
DOMAIN='<environment-id>.<dns_suffix>'
SUPPORT_IP='<main-support-private-ip>'
dig +short "register.$DOMAIN"
curl --noproxy '*' --silent --show-error --max-time 15 \
  --output /dev/null --write-out '%{http_code}\n' "https://register.$DOMAIN/"
# With a working VPN, bypass DNS for this request while retaining Host/SNI and TLS validation:
curl --noproxy '*' --silent --show-error --max-time 15 \
  --resolve "register.$DOMAIN:443:$SUPPORT_IP" \
  --output /dev/null --write-out '%{http_code}\n' "https://register.$DOMAIN/"
```

The last command tests private :443 without editing the hosts file. It does not test public :8443 or validate the VPC DNS view. `dig` also does not show hosts-file overrides; compare it with the browser/request path. A successful HTTP request does not establish an authenticated user journey.

## 6. Where to make a change

| Intended change | Edit / inspect | How it reaches the deployment |
| --- | --- | --- |
| Enable or move public access | `environments.<id>.public_access.applications` in [config](../sandbox-kit.config.json), supported together as `register-id` + `iam`; matching bootstrap scope. | Follow [public selection and moving access](USING-YOUR-SANDBOX.md#public-access-selection). Clear the previous entry before deselecting it; re-apply required bootstrap grants for the new target. |
| Add/change a publicly reachable app path | [Route policy](../scripts/operations/public_access_routes.py), [public probe](../scripts/operations/public_entry_probe.py), [listener verification](../scripts/operations/public_entry_verify.py). | After reviewed code is pushed and CI passes, dispatch a new Orchestrator `verify` with `retry_public_entry=true` on the retained healthy deployment. Removal interrupts access; failed replacement does not restore the old entry. See [updating a running sandbox](UPDATING-RUNNING-SANDBOX.md). |
| Change the NLB, target, SG or private DNS design | [Public-entry Terraform](../terraform/modules/public-entry/main.tf), [machines integration](../terraform/layers/machines/main.tf), [plan checks](../scripts/operations/public_entry_plan.py), [runtime verification](../scripts/operations/public_entry_verify.py), [bootstrap entry permissions](../terraform/bootstrap/public-entry-policy.tf). | Review the complete resource/permission and lifecycle impact. Use a workflow supported by that change; route-policy refresh is not a general infrastructure migration facility. |
| Change private NGINX routing | [RDI renderer](../scripts/operations/reference_host.py), [selection renderer](../scripts/operations/profile_host.py), pinned NGINX templates. | Apply through the supported host/deployment path. Public-entry refresh replaces only its isolated public blocks and does not generally rebuild private host configuration. |
| Change VPN access duration / device registration | `access.personal_vpn_expiry_hours` in config; [personal VPN workflow](../.github/workflows/sandbox-kit-personal-vpn.yml). | `add`/`replace` checks/reconciles the shared peer document and supplies current settings. The duration is a config setting, not a dispatch input. |
| Change personal peer destinations or ports | [Web-host selection](../scripts/operations/vpn_access.py), [gateway enforcement](../scripts/operations/vpn_gateway_peers.py), [shared SSM document](../terraform/modules/shared-access/vpn-peers.tf). | Review the access expansion. Document reconciliation updates the gateway program; existing peer registrations/local routes may also need replacement. It does not automatically broaden every existing peer. |
| Change VPC/subnets, gateway or egress | [Shared access](../terraform/modules/shared-access/main.tf), [shared egress](../terraform/modules/shared-egress/main.tf), [shared-base layer](../terraform/layers/shared-base/main.tf). | Use the administrator setup path and original state. Endpoint changes require a new runner VPN secret and personal settings; private address changes require refreshed routes/hosts entries. |
| Change AWS API permissions | [Bootstrap policies](../terraform/bootstrap/), [runner authorization guide](RUNNER-AWS-ACCESS.md). | Administrator reviews/applies the needed permissions. Changing VPN routes or public DNS cannot grant IAM permissions. |

## 7. Lifecycle effects

| Operation | Networking effect |
| --- | --- |
| Deploy | Checks the shared document and starts the gateway before the chain needs private access. Publishes a selected public entry after workloads are verified and the deployment is retained. |
| Pause | Removes a selected public entry and stops deployment hosts. The shared VPN gateway and peers remain, but the stopped sites are unavailable. |
| Resume | Restarts and verifies hosts; republishes the entry according to retained publication intent. |
| Destroy | Removes deployment/public-entry resources, attempts personal peer cleanup after release, and stops the gateway only when no environment or competing deploy needs it. Shared setup, gateway disk/EIP and NAT resources are retained. |

Use [Using your sandbox](USING-YOUR-SANDBOX.md) for device setup, [Setup from scratch](SETUP-FROM-SCRATCH.md) for bootstrap/network ownership, [Updating a running sandbox](UPDATING-RUNNING-SANDBOX.md) for entry refresh, and [Teardown and destroy](TEARDOWN-AND-DESTROY.md) for removal scope. Relevant orchestration is in [the Orchestrator workflow](../.github/workflows/sandbox-kit-orchestrator.yml); gateway start/stop is in [the shared gateway workflow](../.github/workflows/sandbox-kit-shared-gateway.yml).

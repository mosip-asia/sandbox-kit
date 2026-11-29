# Optional IDA-backed application capability on the existing Main cluster.
# Keep this module and its artifact handoff when disabled: signing storage and
# credentials have stable owners independent of the workload toggle.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm       = { source = "hashicorp/helm", version = "= 2.17.0" }
    kubernetes = { source = "hashicorp/kubernetes", version = "= 2.36.0" }
  }
}
variable "environment_id" { type = string }
variable "domain" { type = string }
variable "enabled" { type = bool }
variable "stage" {
  type    = string
  default = "storage"
  validation {
    condition     = contains(["storage", "bootstrap", "services"], var.stage)
    error_message = "Prepare retained storage before independently reviewed initialization and services."
  }
}
variable "artifacts" {
  type = object({
    chart_paths       = map(string)
    inputs            = map(object({ path = string, sha256 = string }))
    retained          = object({ path = string, sha256 = string })
    lock_path         = string
    postrenderer_path = string
    storage_class     = string
    initialization    = optional(object({ path = string, sha256 = string }))
  })
}
locals {
  labels   = { created-by-sandbox-kit = "true", sandbox-kit-environment = "${var.environment_id}-sandbox-kit" }
  retained = jsondecode(file(var.artifacts.retained.path))
  lock     = jsondecode(file(var.artifacts.lock_path))
  running  = var.enabled && contains(["bootstrap", "services"], var.stage)
  receipt  = var.artifacts.initialization == null ? null : jsondecode(file(var.artifacts.initialization.path))
}
resource "terraform_data" "contract" {
  lifecycle {
    precondition {
      condition     = filesha256(var.artifacts.retained.path) == var.artifacts.retained.sha256 && local.lock.esignet.backend == "ida" && local.lock.esignet.domain == var.domain
      error_message = "Retained inputs and the IDA-backed environment lock must match the reviewed bundle."
    }
    precondition {
      condition     = !local.running || try(local.retained.bootstrap_ready == true, false)
      error_message = "eSignet startup requires actual IDA and CAPTCHA inputs; preparation-only secrets cannot start services."
    }
    precondition {
      condition = !local.running || try(
        filesha256(var.artifacts.initialization.path) == var.artifacts.initialization.sha256 &&
        local.receipt.status == "verified" && local.receipt.environment == var.environment_id &&
        local.receipt.lock_sha256 == filesha256(var.artifacts.lock_path) &&
        local.receipt.database == "mosip_esignet" && local.receipt.backend == "ida" &&
      local.receipt.iam_verified == true, false)
      error_message = "Startup requires a source-bound database and IAM verification handoff from the guarded initializer."
    }
    precondition {
      condition = var.stage != "services" || try(
        local.receipt.misp.status == "verified" &&
        jsondecode(file(var.artifacts.inputs["esignet"].path)).values.podAnnotations["sandbox-kit/licensing-sha256"] == var.artifacts.initialization.sha256 &&
        local.receipt.misp.secret_uid == data.kubernetes_secret_v1.issued_misp[0].metadata[0].uid &&
        local.receipt.misp.key_sha256 == sha256(data.kubernetes_secret_v1.issued_misp[0].data["mosip-esignet-misp-key"]) &&
        length(data.kubernetes_secret_v1.issued_misp[0].data["mosip-esignet-misp-key"]) > 0 &&
        length(local.receipt.misp.certificate_sha256) == 64 &&
      local.receipt.misp.temporary_iam_user_absent == true, false)
      error_message = "Licensed services require the independently verified native MISP Secret, certificate and IAM cleanup handoff."
    }
  }
}
resource "kubernetes_namespace_v1" "retained" {
  metadata {
    name   = "esignet"
    labels = merge(local.labels, { istio-injection = "enabled" })
  }
  lifecycle {
    ignore_changes  = [metadata[0].annotations, metadata[0].labels["field.cattle.io/projectId"]]
  }
  depends_on = [terraform_data.contract]
}
resource "kubernetes_persistent_volume_claim_v1" "signing" {
  metadata {
    name      = "kit-esignet-signing"
    namespace = kubernetes_namespace_v1.retained.metadata[0].name
    labels    = local.labels
  }
  spec {
    access_modes       = ["ReadWriteOnce"]
    storage_class_name = var.artifacts.storage_class
    resources { requests = { storage = "1Gi" } }
  }
  wait_until_bound = false
}
resource "kubernetes_secret_v1" "credentials" {
  metadata {
    name      = "kit-esignet-credentials"
    namespace = kubernetes_namespace_v1.retained.metadata[0].name
    labels    = local.labels
  }
  type = "Opaque"
  data = sensitive(local.retained.credentials)
}
resource "kubernetes_secret_v1" "signing_pin" {
  metadata {
    name      = "softhsm-esignet"
    namespace = kubernetes_namespace_v1.retained.metadata[0].name
    labels    = local.labels
  }
  type = "Opaque"
  data = sensitive({ security-pin = local.retained.credentials.security-pin })
}
resource "kubernetes_secret_v1" "application" {
  metadata {
    name      = "kit-esignet-application"
    namespace = kubernetes_namespace_v1.retained.metadata[0].name
    labels    = local.labels
  }
  type = "Opaque"
  data = sensitive(local.retained.application)
}

# Terraform retains identity; the receipt-protected native Job is the sole data
# writer after creation. Empty initial data means unissued, never accepted.
resource "kubernetes_secret_v1" "misp" {
  metadata {
    name      = "esignet-misp-onboarder-key"
    namespace = kubernetes_namespace_v1.retained.metadata[0].name
    labels    = local.labels
  }
  type = "Opaque"
  data = sensitive(try(local.retained.misp, { mosip-esignet-misp-key = "" }))
  lifecycle {
    ignore_changes  = [data, metadata[0].annotations["kubectl.kubernetes.io/last-applied-configuration"]]
  }
}
data "kubernetes_secret_v1" "issued_misp" {
  count = var.stage == "services" ? 1 : 0
  metadata {
    name      = "esignet-misp-onboarder-key"
    namespace = "esignet"
  }
}
resource "kubernetes_role_v1" "misp_writer" {
  metadata {
    name      = "kit-esignet-misp-writer"
    namespace = kubernetes_namespace_v1.retained.metadata[0].name
    labels    = local.labels
  }
  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["esignet-misp-onboarder-key"]
    verbs          = ["get", "patch"]
  }
}
resource "kubernetes_role_binding_v1" "misp_writer" {
  metadata {
    name      = "kit-esignet-misp-writer"
    namespace = kubernetes_namespace_v1.retained.metadata[0].name
    labels    = local.labels
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.misp_writer.metadata[0].name
  }
  subject {
    kind      = "ServiceAccount"
    name      = "esignet-partner-onboarder"
    namespace = kubernetes_namespace_v1.retained.metadata[0].name
  }
}

module "shared_copies" {
  source         = "../mosip-copy"
  environment_id = var.environment_id
  copies = {
    config_server    = { kind = "ConfigMap", name = "config-server-share", source = "config-server", target = "esignet" }
    postgres         = { kind = "Secret", name = "postgres-postgresql", source = "postgres", target = "esignet" }
    db_password      = { kind = "Secret", name = "db-common-secrets", source = "postgres", target = "esignet" }
    keycloak         = { kind = "Secret", name = "keycloak", source = "keycloak", target = "esignet" }
    keycloak_clients = { kind = "Secret", name = "keycloak-client-secrets", source = "keycloak", target = "esignet" }
    keycloak_env     = { kind = "ConfigMap", name = "keycloak-env-vars", source = "keycloak", target = "esignet" }
    keycloak_host    = { kind = "ConfigMap", name = "keycloak-host", source = "keycloak", target = "esignet" }
    s3               = { kind = "Secret", name = "s3", source = "s3", target = "esignet" }
  }
  depends_on = [kubernetes_namespace_v1.retained]
}
data "kubernetes_config_map_v1" "global" {
  metadata {
    name      = "global"
    namespace = "default"
  }
}
resource "kubernetes_config_map_v1" "global" {
  metadata {
    name      = "global"
    namespace = kubernetes_namespace_v1.retained.metadata[0].name
    labels    = local.labels
  }
  data = merge(data.kubernetes_config_map_v1.global.data, { mosip-esignet-host = "esignet.${var.domain}" })
}
module "redis" {
  count             = local.running ? 1 : 0
  source            = "../mosip-release"
  layer             = "esignet"
  release           = "esignet-redis"
  namespace         = "esignet"
  environment_id    = var.environment_id
  chart_path        = var.artifacts.chart_paths["esignet-redis"]
  input_path        = var.artifacts.inputs["esignet-redis"].path
  input_sha256      = var.artifacts.inputs["esignet-redis"].sha256
  lock_path         = var.artifacts.lock_path
  postrenderer_path = var.artifacts.postrenderer_path
  depends_on        = [kubernetes_secret_v1.credentials, module.shared_copies]
}
module "signing" {
  count             = local.running ? 1 : 0
  source            = "../mosip-release"
  layer             = "esignet"
  release           = "softhsm-esignet"
  namespace         = "esignet"
  environment_id    = var.environment_id
  chart_path        = var.artifacts.chart_paths["softhsm-esignet"]
  input_path        = var.artifacts.inputs["softhsm-esignet"].path
  input_sha256      = var.artifacts.inputs["softhsm-esignet"].sha256
  lock_path         = var.artifacts.lock_path
  postrenderer_path = var.artifacts.postrenderer_path
  depends_on        = [kubernetes_secret_v1.signing_pin, kubernetes_persistent_volume_claim_v1.signing, module.redis]
}
module "artifactory" {
  count             = local.running ? 1 : 0
  source            = "../mosip-release"
  layer             = "esignet"
  release           = "artifactory-1202"
  namespace         = "esignet"
  environment_id    = var.environment_id
  chart_path        = var.artifacts.chart_paths["artifactory-1202"]
  input_path        = var.artifacts.inputs["artifactory-1202"].path
  input_sha256      = var.artifacts.inputs["artifactory-1202"].sha256
  lock_path         = var.artifacts.lock_path
  postrenderer_path = var.artifacts.postrenderer_path
  depends_on        = [module.signing]
}
module "backend" {
  count             = local.running ? 1 : 0
  source            = "../mosip-release"
  layer             = "esignet"
  release           = "esignet"
  namespace         = "esignet"
  environment_id    = var.environment_id
  chart_path        = var.artifacts.chart_paths["esignet"]
  input_path        = var.artifacts.inputs["esignet"].path
  input_sha256      = var.artifacts.inputs["esignet"].sha256
  lock_path         = var.artifacts.lock_path
  postrenderer_path = var.artifacts.postrenderer_path
  depends_on        = [module.artifactory, kubernetes_secret_v1.application, kubernetes_secret_v1.misp]
}
module "ui" {
  count             = local.running ? 1 : 0
  source            = "../mosip-release"
  layer             = "esignet"
  release           = "oidc-ui"
  namespace         = "esignet"
  environment_id    = var.environment_id
  chart_path        = var.artifacts.chart_paths["oidc-ui"]
  input_path        = var.artifacts.inputs["oidc-ui"].path
  input_sha256      = var.artifacts.inputs["oidc-ui"].sha256
  lock_path         = var.artifacts.lock_path
  postrenderer_path = var.artifacts.postrenderer_path
  depends_on        = [module.backend]
}
resource "kubernetes_manifest" "gateway" {
  count = local.running ? 1 : 0
  manifest = {
    apiVersion = "networking.istio.io/v1alpha3"
    kind       = "Gateway"
    metadata   = { name = "kit-esignet-gateway", namespace = "esignet", labels = local.labels }
    spec = {
      selector = { istio = "ingressgateway" }
      servers = [{ hosts = ["esignet.${var.domain}"], port = { name = "http", number = 80, protocol = "HTTP" } }]
    }
  }
}
resource "kubernetes_manifest" "route" {
  count = local.running ? 1 : 0
  manifest = {
    apiVersion = "networking.istio.io/v1alpha3"
    kind       = "VirtualService"
    metadata   = { name = "kit-esignet", namespace = "esignet", labels = local.labels }
    spec = {
      hosts    = ["esignet.${var.domain}"]
      gateways = ["esignet/kit-esignet-gateway"]
      http = [
        { match = [{ uri = { prefix = "/v1/esignet" } }], route = [{ destination = { host = "esignet", port = { number = 80 } } }], headers = { request = { set = { x-forwarded-proto = "https" } } } },
        { route = [{ destination = { host = "oidc-ui", port = { number = 80 } } }], headers = { request = { set = { x-forwarded-proto = "https" } } } }
      ]
    }
  }
  depends_on = [module.ui, kubernetes_manifest.gateway]
}
output "handoff" {
  value = { enabled = var.enabled, stage = var.stage, domain = "esignet.${var.domain}", additional_vms = 0,
  signing_storage_retained = true, runtime_accepted = false }
}

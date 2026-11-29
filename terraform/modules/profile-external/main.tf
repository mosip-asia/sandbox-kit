# External services for a selection-profile environment (D3 Option A).
# Reuses the reference owners unchanged: external-bootstrap (the same six objects),
# external-release for every chart, and the reference install order and
# PostgreSQL binding of external-services. PostgreSQL itself runs on the
# environment's support host. Not installed: ClamAV, ActiveMQ (stubbed below),
# Kafka UI, the landing page release and the Kafka routing add-on.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm       = { source = "hashicorp/helm", version = "= 2.17.0" }
    kubernetes = { source = "hashicorp/kubernetes", version = "= 2.36.0" }
  }
}

# Declared environments from sandbox-kit.config.json (D6); data only.
module "kit" {
  source = "../kit-environments"
}

variable "environment_id" {
  type = string
  validation {
    condition     = try(module.kit.environments[var.environment_id].profile != "rdi-reference", false)
    error_message = "Use a selection-profile environment declared in sandbox-kit.config.json; rdi-reference keeps external-services."
  }
}
variable "chart_paths" { type = map(string) }
variable "inputs" {
  type        = map(object({ path = string, sha256 = string }))
  description = "Compiled by scripts/implementation/profile_external_inputs.py: one input per release plus bootstrap, stubs and postgres-credential."
}
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }

locals {
  # The reference order (upstream external priorities), less the releases this profile drops.
  order              = ["postgres-init", "keycloak", "keycloak-init", "softhsm-kernel", "softhsm-ida", "minio", "kafka", "istio-addons-psql", "istio-addons-iam", "istio-addons-minio"]
  releases           = toset(local.order)
  postgres_init_sets = jsondecode(file(var.inputs["postgres-init"].path)).sets
  labels             = { created-by-sandbox-kit = "true", sandbox-kit-environment = "${var.environment_id}-sandbox-kit" }
  stubs              = { for o in jsondecode(file(var.inputs["stubs"].path)).resources : "${o.kind}/${o.metadata.namespace}/${o.metadata.name}" => o }
}

module "bootstrap" {
  source         = "../external-bootstrap"
  environment_id = var.environment_id
  input_path     = var.inputs["bootstrap"].path
  input_sha256   = var.inputs["bootstrap"].sha256
}

resource "kubernetes_namespace_v1" "external" {
  # activemq holds only the stub objects config-server reads; no broker runs.
  for_each = toset(["activemq", "kafka", "keycloak", "minio", "postgres"])
  metadata {
    name   = each.key
    labels = local.labels
  }
  lifecycle {
    precondition {
      condition     = alltrue([for name in concat(local.order, ["bootstrap", "stubs", "postgres-credential"]) : contains(keys(var.inputs), name)]) && alltrue([for name in local.order : contains(keys(var.chart_paths), name)])
      error_message = "Every selected external release needs one compiled input and one locked chart."
    }
    precondition {
      condition     = filesha256(var.inputs["stubs"].path) == var.inputs["stubs"].sha256 && alltrue([for o in values(local.stubs) : o.metadata.namespace == "activemq" && o.metadata.labels == local.labels])
      error_message = "Stub objects changed after review or leave the activemq namespace."
    }
  }
}

resource "kubernetes_config_map_v1" "stub" {
  for_each = { for key, o in local.stubs : key => o if o.kind == "ConfigMap" }
  metadata {
    name      = each.value.metadata.name
    namespace = kubernetes_namespace_v1.external["activemq"].metadata[0].name
    labels    = local.labels
  }
  data = each.value.data
}

resource "kubernetes_secret_v1" "stub" {
  for_each = { for key, o in local.stubs : key => o if o.kind == "Secret" }
  metadata {
    name      = each.value.metadata.name
    namespace = kubernetes_namespace_v1.external["activemq"].metadata[0].name
    labels    = local.labels
  }
  type        = "Opaque"
  binary_data = each.value.data
}

resource "kubernetes_secret_v1" "postgres" {
  metadata {
    name      = "postgres-postgresql"
    namespace = kubernetes_namespace_v1.external["postgres"].metadata[0].name
    labels    = local.labels
  }
  type = "Opaque"
  data = { postgres-password = sensitive(jsondecode(file(var.inputs["postgres-credential"].path)).password) }
  lifecycle {
    precondition {
      condition     = filesha256(var.inputs["postgres-credential"].path) == var.inputs["postgres-credential"].sha256 && length(jsondecode(file(var.inputs["postgres-credential"].path)).password) >= 32
      error_message = "Bind the retained support-host PostgreSQL root credential before schema initialization."
    }
  }
}

# Preserve the native postgres chart's application interface for the support-host database.
resource "kubernetes_config_map_v1" "postgres_setup" {
  metadata {
    name      = "postgres-setup-config"
    namespace = kubernetes_namespace_v1.external["postgres"].metadata[0].name
    labels    = local.labels
  }
  data = {
    mosip-database-hostname-override = local.postgres_init_sets["databases.mosip_master.host"]
    mosip-database-port-override     = tostring(local.postgres_init_sets["databases.mosip_master.port"])
  }
}

module "postgres_init" {
  source            = "../external-release"
  release           = "postgres-init"
  namespace         = kubernetes_namespace_v1.external["postgres"].metadata[0].name
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["postgres-init"]
  input_path        = var.inputs["postgres-init"].path
  input_sha256      = var.inputs["postgres-init"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [kubernetes_secret_v1.postgres, module.bootstrap]
}

module "keycloak" {
  source            = "../external-release"
  release           = "keycloak"
  namespace         = kubernetes_namespace_v1.external["keycloak"].metadata[0].name
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["keycloak"]
  input_path        = var.inputs["keycloak"].path
  input_sha256      = var.inputs["keycloak"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.postgres_init]
}

module "keycloak_init" {
  source            = "../external-release"
  release           = "keycloak-init"
  namespace         = kubernetes_namespace_v1.external["keycloak"].metadata[0].name
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["keycloak-init"]
  input_path        = var.inputs["keycloak-init"].path
  input_sha256      = var.inputs["keycloak-init"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.keycloak]
}

module "softhsm_kernel" {
  source            = "../external-release"
  release           = "softhsm-kernel"
  namespace         = module.bootstrap.namespace_names["softhsm"]
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["softhsm-kernel"]
  input_path        = var.inputs["softhsm-kernel"].path
  input_sha256      = var.inputs["softhsm-kernel"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.keycloak_init]
}

module "softhsm_ida" {
  source            = "../external-release"
  release           = "softhsm-ida"
  namespace         = module.bootstrap.namespace_names["softhsm"]
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["softhsm-ida"]
  input_path        = var.inputs["softhsm-ida"].path
  input_sha256      = var.inputs["softhsm-ida"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.softhsm_kernel]
}

module "minio" {
  source            = "../external-release"
  release           = "minio"
  namespace         = kubernetes_namespace_v1.external["minio"].metadata[0].name
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["minio"]
  input_path        = var.inputs["minio"].path
  input_sha256      = var.inputs["minio"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  extra_values      = module.bootstrap.minio_auth_values
  depends_on        = [module.softhsm_ida]
}

module "kafka" {
  source            = "../external-release"
  release           = "kafka"
  namespace         = kubernetes_namespace_v1.external["kafka"].metadata[0].name
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["kafka"]
  input_path        = var.inputs["kafka"].path
  input_sha256      = var.inputs["kafka"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.minio, kubernetes_config_map_v1.stub, kubernetes_secret_v1.stub]
}

module "istio_addons_psql" {
  source            = "../external-release"
  release           = "istio-addons-psql"
  namespace         = kubernetes_namespace_v1.external["postgres"].metadata[0].name
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["istio-addons-psql"]
  input_path        = var.inputs["istio-addons-psql"].path
  input_sha256      = var.inputs["istio-addons-psql"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.kafka]
}

module "istio_addons_iam" {
  source            = "../external-release"
  release           = "istio-addons-iam"
  namespace         = kubernetes_namespace_v1.external["keycloak"].metadata[0].name
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["istio-addons-iam"]
  input_path        = var.inputs["istio-addons-iam"].path
  input_sha256      = var.inputs["istio-addons-iam"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.istio_addons_psql]
}

module "istio_addons_minio" {
  source            = "../external-release"
  release           = "istio-addons-minio"
  namespace         = kubernetes_namespace_v1.external["minio"].metadata[0].name
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["istio-addons-minio"]
  input_path        = var.inputs["istio-addons-minio"].path
  input_sha256      = var.inputs["istio-addons-minio"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.istio_addons_iam]
}

output "handoff" {
  value = { external_releases = length(local.releases), stubs = sort(keys(local.stubs)), runtime_accepted = false, actions_enabled = false }
}

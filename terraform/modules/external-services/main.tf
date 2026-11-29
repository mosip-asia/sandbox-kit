# Preserve pinned Infra external priorities with explicit owners and dependencies.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm       = { source = "hashicorp/helm", version = "= 2.17.0" }
    kubernetes = { source = "hashicorp/kubernetes", version = "= 2.36.0" }
  }
}
variable "environment_id" { type = string }
variable "chart_paths" { type = map(string) }
variable "inputs" { type = map(object({ path = string, sha256 = string })) }
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }
locals {
  postgres_init_sets = jsondecode(file(var.inputs["postgres-init"].path)).sets
  labels             = { created-by-sandbox-kit = "true", sandbox-kit-environment = "${var.environment_id}-sandbox-kit" }
}
module "bootstrap" {
  source         = "../external-bootstrap"
  environment_id = var.environment_id
  input_path     = var.inputs["bootstrap"].path
  input_sha256   = var.inputs["bootstrap"].sha256
}
resource "kubernetes_namespace_v1" "external" {
  for_each = toset(["activemq", "clamav", "kafka", "keycloak", "minio", "postgres"])
  metadata {
    name   = each.key
    labels = local.labels
  }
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

# Preserve the native postgres chart's application interface for the standalone database.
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

module "clamav" {
  source            = "../external-release"
  release           = "clamav"
  namespace         = kubernetes_namespace_v1.external["clamav"].metadata[0].name
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["clamav"]
  input_path        = var.inputs["clamav"].path
  input_sha256      = var.inputs["clamav"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.minio]
}

module "activemq" {
  source            = "../external-release"
  release           = "activemq"
  namespace         = kubernetes_namespace_v1.external["activemq"].metadata[0].name
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["activemq"]
  input_path        = var.inputs["activemq"].path
  input_sha256      = var.inputs["activemq"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.clamav]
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
  depends_on        = [module.activemq]
}

module "kafka_ui" {
  source            = "../external-release"
  release           = "kafka-ui"
  namespace         = kubernetes_namespace_v1.external["kafka"].metadata[0].name
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["kafka-ui"]
  input_path        = var.inputs["kafka-ui"].path
  input_sha256      = var.inputs["kafka-ui"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.kafka]
}

module "landing_page" {
  source            = "../external-release"
  release           = "landing-page"
  namespace         = module.bootstrap.namespace_names["landing-page"]
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["landing-page"]
  input_path        = var.inputs["landing-page"].path
  input_sha256      = var.inputs["landing-page"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.kafka_ui]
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
  depends_on        = [module.landing_page]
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

module "istio_addons_kafka" {
  source            = "../external-release"
  release           = "istio-addons-kafka"
  namespace         = kubernetes_namespace_v1.external["kafka"].metadata[0].name
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["istio-addons-kafka"]
  input_path        = var.inputs["istio-addons-kafka"].path
  input_sha256      = var.inputs["istio-addons-kafka"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.istio_addons_minio]
}

output "handoff" {
  value = { external_releases = 15, runtime_accepted = false, actions_enabled = false }
}

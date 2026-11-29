# Explicit resource equivalents of four pinned Infra external hooks.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    kubernetes = { source = "hashicorp/kubernetes", version = "= 2.36.0" }
  }
}
variable "environment_id" {
  type = string
  validation {
    condition     = contains(keys(module.kit.environments), var.environment_id)
    error_message = "This prepared bootstrap needs an environment declared in sandbox-kit.config.json."
  }
}
# Declared environments from sandbox-kit.config.json (D6); data only.
module "kit" {
  source = "../kit-environments"
}
variable "input_path" { type = string }
variable "input_sha256" { type = string }
locals {
  objects    = jsondecode(file(var.input_path)).resources
  configmaps = { for resource in local.objects : "${resource.metadata.namespace}/${resource.metadata.name}" => resource if resource.kind == "ConfigMap" }
  secrets    = { for resource in local.objects : "${resource.metadata.namespace}/${resource.metadata.name}" => resource if resource.kind == "Secret" }
  labels     = { created-by-sandbox-kit = "true", sandbox-kit-environment = "${var.environment_id}-sandbox-kit" }
}
resource "kubernetes_namespace_v1" "external" {
  for_each = toset(["s3", "captcha", "landing-page", "msg-gateways", "softhsm"])
  metadata {
    name   = each.key
    labels = merge(local.labels, contains(["s3", "landing-page", "softhsm", "captcha"], each.key) ? { istio-injection = "enabled" } : {})
  }
  lifecycle {
    precondition {
      condition     = filesha256(var.input_path) == var.input_sha256
      error_message = "External bootstrap input differs from the reviewed hash."
    }
    precondition {
      condition     = length(local.objects) == 6 && toset(keys(local.configmaps)) == toset(["s3/s3", "landing-page/global", "msg-gateways/msg-gateway"]) && toset(keys(local.secrets)) == toset(["s3/s3", "captcha/mosip-captcha", "msg-gateways/msg-gateway"]) && alltrue([for object in local.objects : object.apiVersion == "v1" && object.metadata.labels == local.labels])
      error_message = "Only the six declared owned bootstrap objects are allowed."
    }
    precondition {
      condition     = local.configmaps["landing-page/global"].data["installation-domain"] == module.kit.environments[var.environment_id].domain
      error_message = "Landing-page configuration belongs to another environment."
    }
  }
}
resource "kubernetes_config_map_v1" "external" {
  for_each = local.configmaps
  metadata {
    name      = each.value.metadata.name
    namespace = kubernetes_namespace_v1.external[each.value.metadata.namespace].metadata[0].name
    labels    = local.labels
  }
  data = each.value.data
}
resource "kubernetes_secret_v1" "external" {
  for_each = local.secrets
  metadata {
    name      = each.value.metadata.name
    namespace = kubernetes_namespace_v1.external[each.value.metadata.namespace].metadata[0].name
    labels    = local.labels
  }
  type = "Opaque"
  data = sensitive({ for key, value in each.value.data : key => base64decode(value) })
}
output "minio_auth_values" {
  sensitive = true
  value = { auth = {
    rootUser     = kubernetes_config_map_v1.external["s3/s3"].data["s3-user-key"]
    rootPassword = kubernetes_secret_v1.external["s3/s3"].data["s3-user-secret"]
  } }
}
output "namespace_names" {
  value = { for key, resource in kubernetes_namespace_v1.external : key => resource.metadata[0].name }
}

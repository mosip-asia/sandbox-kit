# Opt-in source preparation only. Public lifecycle Actions remain gated.
terraform {
  required_providers {
    helm       = { source = "hashicorp/helm", version = "= 2.17.0" }
    kubernetes = { source = "hashicorp/kubernetes", version = "= 2.36.0" }
  }
}
variable "applications" {
  type = object({
    kubeconfig_path       = string
    chart_paths           = map(string)
    inputs                = map(object({ path = string, sha256 = string }))
    lock_path             = string
    postrenderer_path     = string
    integration_lock_path = optional(string)
  })
  default = null
  validation {
    condition     = var.applications == null ? true : var.configuration.profile == "rdi-reference" && try(var.configuration.environment_id == module.kit.reference.id && "${var.configuration.environment_id}.${var.configuration.dns_suffix}" == module.kit.reference.domain, false)
    error_message = "Only the registered reference environment is supported."
  }
}
provider "helm" {
  kubernetes { config_path = var.applications != null ? var.applications.kubeconfig_path : var.selection != null ? var.selection.kubeconfig_path : "unavailable.kubeconfig" }
}
provider "kubernetes" {
  # Rancher adds these fields after namespace creation; it owns their lifecycle.
  ignore_annotations = ["^cattle\\.io/status$", "^field\\.cattle\\.io/projectId$", "^lifecycle\\.cattle\\.io/create\\.namespace-auth$", "^management\\.cattle\\.io/no-default-sa-token$"]
  ignore_labels      = ["^field\\.cattle\\.io/projectId$"]
  config_path        = var.applications != null ? var.applications.kubeconfig_path : var.selection != null ? var.selection.kubeconfig_path : "unavailable.kubeconfig"
}
module "applications" {
  count                 = var.applications == null ? 0 : 1
  source                = "../../modules/mosip-applications"
  environment_id        = var.configuration.environment_id
  chart_paths           = var.applications.chart_paths
  inputs                = var.applications.inputs
  lock_path             = var.applications.lock_path
  postrenderer_path     = var.applications.postrenderer_path
  integration_lock_path = var.applications.integration_lock_path
}
output "applications" {
  value = var.applications == null ? null : module.applications[0].handoff
}

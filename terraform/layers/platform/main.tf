terraform {
  required_version = "= 1.16.0"
  backend "s3" {}
  required_providers {
    helm       = { source = "hashicorp/helm", version = "= 2.17.0" }
    kubernetes = { source = "hashicorp/kubernetes", version = "= 2.36.0" }
  }
}

variable "configuration" {
  description = "Non-secret input; the shared environment-contract module validates its complete schema."
  type        = any
}

# Declared environments from sandbox-kit.config.json (D6); data only.
module "kit" {
  source = "../../modules/kit-environments"
}

module "environment" {
  source        = "../../modules/environment-contract"
  configuration = var.configuration
}

variable "foundation" {
  description = "Foundation-only CSI handoff. Null keeps this layer unavailable; kubeconfig stays protected."
  type = object({
    kubeconfig_path   = string, chart_path = string, lock_path = string,
    postrenderer_path = string, nfs_server = string
  })
  default = null
}

provider "helm" {
  kubernetes { config_path = var.reference != null ? var.reference.main_kubeconfig_path : var.selection != null ? var.selection.kubeconfig_path : (var.foundation == null ? "unavailable.kubeconfig" : var.foundation.kubeconfig_path) }
}
provider "kubernetes" {
  # Rancher adds these fields after namespace creation; it owns their lifecycle.
  ignore_annotations = ["^cattle\\.io/status$", "^field\\.cattle\\.io/projectId$", "^lifecycle\\.cattle\\.io/create\\.namespace-auth$", "^management\\.cattle\\.io/no-default-sa-token$"]
  ignore_labels      = ["^field\\.cattle\\.io/projectId$"]
  config_path        = var.reference != null ? var.reference.main_kubeconfig_path : var.selection != null ? var.selection.kubeconfig_path : (var.foundation == null ? "unavailable.kubeconfig" : var.foundation.kubeconfig_path)
}

module "foundation_storage" {
  count             = var.foundation == null ? 0 : 1
  source            = "../../modules/foundation-storage"
  chart_path        = var.foundation.chart_path
  lock_path         = var.foundation.lock_path
  postrenderer_path = var.foundation.postrenderer_path
  server            = var.foundation.nfs_server
  domain            = module.environment.contract.domain
}

output "foundation_storage" {
  value = var.foundation == null ? null : module.foundation_storage[0].handoff
}

output "contract" {
  value = module.environment.contract
}

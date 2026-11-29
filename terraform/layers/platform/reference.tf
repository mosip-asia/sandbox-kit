# Prepared reference path. Actions availability remains separately gated.
variable "reference" {
  type = object({
    stage                       = optional(string, "complete")
    main_kubeconfig_path        = string
    observation_kubeconfig_path = string
    lock_path                   = string
    postrenderer_path           = string
    storage                     = object({ chart_path = string, main_server = string, observation_server = string })
    prerequisites               = object({ chart_paths = map(string), inputs = map(object({ path = string, sha256 = string })) })
    observation                 = object({ chart_paths = map(string), inputs = map(object({ path = string, sha256 = string })) })
    external                    = object({ chart_paths = map(string), inputs = map(object({ path = string, sha256 = string })) })
  })
  default = null
  validation {
    condition     = var.reference == null ? true : contains(["observation", "complete"], var.reference.stage)
    error_message = "Reference stage must be observation or complete."
  }
  validation {
    condition     = var.reference == null || var.foundation == null
    error_message = "Choose the reference or legacy foundation owner, never both."
  }
  validation {
    condition     = var.reference == null ? true : var.reference.main_kubeconfig_path != var.reference.observation_kubeconfig_path
    error_message = "Reference clusters require separate explicit kubeconfig handoffs."
  }
  validation {
    condition     = var.reference == null ? true : var.configuration.profile == "rdi-reference" && try(var.configuration.environment_id == module.kit.reference.id && "${var.configuration.environment_id}.${var.configuration.dns_suffix}" == module.kit.reference.domain, false)
    error_message = "Only the registered rdi-reference domain is supported."
  }
}
provider "helm" {
  alias = "observation"
  kubernetes { config_path = var.reference == null ? "unavailable.kubeconfig" : var.reference.observation_kubeconfig_path }
}
provider "kubernetes" {
  # Rancher adds these fields after namespace creation; it owns their lifecycle.
  ignore_annotations = ["^cattle\\.io/status$", "^field\\.cattle\\.io/projectId$", "^lifecycle\\.cattle\\.io/create\\.namespace-auth$", "^management\\.cattle\\.io/no-default-sa-token$"]
  ignore_labels      = ["^field\\.cattle\\.io/projectId$"]
  alias              = "observation"
  config_path        = var.reference == null ? "unavailable.kubeconfig" : var.reference.observation_kubeconfig_path
}
module "reference" {
  count  = var.reference == null ? 0 : 1
  source = "../../modules/reference-platform"
  providers = {
    helm                   = helm
    kubernetes             = kubernetes
    helm.observation       = helm.observation
    kubernetes.observation = kubernetes.observation
  }
  stage             = var.reference.stage
  environment_id    = var.configuration.environment_id
  lock_path         = var.reference.lock_path
  postrenderer_path = var.reference.postrenderer_path
  storage           = var.reference.storage
  prerequisites     = var.reference.prerequisites
  observation       = var.reference.observation
  external          = var.reference.external
}
output "reference" {
  value = var.reference == null ? null : module.reference[0].handoff
}

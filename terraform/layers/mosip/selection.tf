# Selection application tiers share the MOSIP stage and state owner.
variable "selection" {
  type = object({
    kubeconfig_path       = string
    kubectl_path          = string
    chart_paths           = map(string)
    inputs                = map(object({ path = string, sha256 = string }))
    lock_path             = string
    postrenderer_path     = string
    integration_lock_path = optional(string)
    plan_path             = string
  })
  default = null
  validation {
    condition = var.selection == null ? true : (
      var.applications == null &&
      try(module.kit.environments[var.configuration.environment_id].profile == var.configuration.profile && var.configuration.profile != "rdi-reference", false)
    )
    error_message = "Selection applications require a declared selection profile and exclude reference applications."
  }
}

module "selection_applications" {
  count                 = var.selection == null ? 0 : 1
  source                = "../../modules/mosip-applications-profile"
  environment_id        = var.configuration.environment_id
  profile               = var.configuration.profile
  kubeconfig_path       = var.selection.kubeconfig_path
  kubectl_path          = var.selection.kubectl_path
  chart_paths           = var.selection.chart_paths
  inputs                = var.selection.inputs
  lock_path             = var.selection.lock_path
  postrenderer_path     = var.selection.postrenderer_path
  integration_lock_path = var.selection.integration_lock_path
  plan_path             = var.selection.plan_path
}

output "selection" {
  value = var.selection == null ? null : module.selection_applications[0].handoff
}

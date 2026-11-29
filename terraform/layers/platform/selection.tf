# Selection profiles use the existing platform stage. External services are
# composed here after mesh and gateway owners, not dispatched as a new stage.
variable "selection" {
  type = object({
    kubeconfig_path   = string
    lock_path         = string
    postrenderer_path = string
    storage           = object({ chart_path = string, server = string })
    platform          = object({ chart_paths = map(string), inputs = map(object({ path = string, sha256 = string })) })
    external          = object({ chart_paths = map(string), inputs = map(object({ path = string, sha256 = string })) })
  })
  default = null
  validation {
    condition = var.selection == null ? true : (
      var.reference == null && var.foundation == null &&
      try(module.kit.environments[var.configuration.environment_id].profile == var.configuration.profile && var.configuration.profile != "rdi-reference", false)
    )
    error_message = "Selection platform requires a declared selection profile and excludes reference and foundation owners."
  }
}

module "selection_platform" {
  count             = var.selection == null ? 0 : 1
  source            = "../../modules/profile-platform"
  environment_id    = var.configuration.environment_id
  lock_path         = var.selection.lock_path
  postrenderer_path = var.selection.postrenderer_path
  storage           = var.selection.storage
  chart_paths       = var.selection.platform.chart_paths
  inputs            = var.selection.platform.inputs
}

module "selection_external" {
  count             = var.selection == null ? 0 : 1
  source            = "../../modules/profile-external"
  environment_id    = var.configuration.environment_id
  lock_path         = var.selection.lock_path
  postrenderer_path = var.selection.postrenderer_path
  chart_paths       = var.selection.external.chart_paths
  inputs            = var.selection.external.inputs
  depends_on        = [module.selection_platform]
}

output "selection" {
  value = var.selection == null ? null : {
    platform = module.selection_platform[0].handoff
    external = module.selection_external[0].handoff
  }
}

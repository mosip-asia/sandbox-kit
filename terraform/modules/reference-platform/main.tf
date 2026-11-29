# Two explicit cluster providers; no kubeconfig discovery or implicit OBS omission.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm = {
      source                = "hashicorp/helm", version = "= 2.17.0"
      configuration_aliases = [helm.observation]
    }
    kubernetes = {
      source                = "hashicorp/kubernetes", version = "= 2.36.0"
      configuration_aliases = [kubernetes.observation]
    }
  }
}
variable "environment_id" {
  type = string
  validation {
    condition     = try(var.environment_id == module.kit.reference.id, false)
    error_message = "Only the registered reference environment is supported."
  }
}
variable "stage" {
  type    = string
  default = "complete"
  validation {
    condition     = contains(["observation", "complete"], var.stage)
    error_message = "Choose observation first, then complete after the Rancher handoff."
  }
}
# Declared environments from sandbox-kit.config.json (D6); data only.
module "kit" {
  source = "../kit-environments"
}
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }
variable "storage" {
  type = object({ chart_path = string, main_server = string, observation_server = string })
  validation {
    condition     = var.storage.main_server != var.storage.observation_server
    error_message = "Main and OBS require their independently owned support hosts."
  }
}
variable "prerequisites" {
  type = object({ chart_paths = map(string), inputs = map(object({ path = string, sha256 = string })) })
}
variable "observation" {
  type = object({ chart_paths = map(string), inputs = map(object({ path = string, sha256 = string })) })
}
variable "external" {
  type = object({ chart_paths = map(string), inputs = map(object({ path = string, sha256 = string })) })
}
module "main_storage" {
  source            = "../foundation-storage"
  environment_id    = var.environment_id
  chart_path        = var.storage.chart_path
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  server            = var.storage.main_server
  domain            = module.kit.reference.domain
  include_activemq  = true
}
module "observation_storage" {
  source            = "../foundation-storage"
  providers         = { helm = helm.observation, kubernetes = kubernetes.observation }
  environment_id    = var.environment_id
  chart_path        = var.storage.chart_path
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  server            = var.storage.observation_server
  domain            = module.kit.reference.domain
  include_activemq  = false
}
module "observation" {
  source            = "../observation"
  providers         = { helm = helm.observation, kubernetes = kubernetes.observation }
  environment_id    = var.environment_id
  chart_paths       = var.observation.chart_paths
  inputs            = var.observation.inputs
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.observation_storage]
}
module "prerequisites" {
  count             = var.stage == "complete" ? 1 : 0
  source            = "../platform-prerequisites"
  environment_id    = var.environment_id
  domain            = module.kit.reference.domain
  chart_paths       = var.prerequisites.chart_paths
  inputs            = var.prerequisites.inputs
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.main_storage, module.observation]
}
module "external" {
  count             = var.stage == "complete" ? 1 : 0
  source            = "../external-services"
  environment_id    = var.environment_id
  chart_paths       = var.external.chart_paths
  inputs            = var.external.inputs
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.prerequisites]
}
output "handoff" {
  value = {
    environment                     = var.environment_id
    main_storage_classes            = module.main_storage.handoff.storage_classes
    observation_storage_classes     = module.observation_storage.handoff.storage_classes
    observation                     = module.observation.handoff
    prerequisites                   = var.stage == "complete" ? module.prerequisites[0].handoff : null
    runtime_accepted                = false
    rancher_integration_required    = true
    generated_assertions_required   = true
    external_result_checks_required = true
  }
}

# Preserve existing complete-stage owner addresses when introducing OBS staging.
moved {
  from = module.prerequisites
  to   = module.prerequisites[0]
}
moved {
  from = module.external
  to   = module.external[0]
}

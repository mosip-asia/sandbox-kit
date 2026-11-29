# Two explicit cluster providers; no kubeconfig discovery or implicit OBS omission.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm = {
      source = "hashicorp/helm", version = "= 2.17.0"
    }
    kubernetes = {
      source = "hashicorp/kubernetes", version = "= 2.36.0"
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
# Declared environments from sandbox-kit.config.json (D6); data only.
module "kit" {
  source = "../../modules/kit-environments"
}
variable "stage" {
  type    = string
  default = "complete"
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

provider "helm" {
  kubernetes { config_path = "offline-main.kubeconfig" }
}
provider "kubernetes" { config_path = "offline-main.kubeconfig" }
provider "helm" {
  alias = "observation"
  kubernetes { config_path = "offline-observation.kubeconfig" }
}
provider "kubernetes" {
  alias       = "observation"
  config_path = "offline-observation.kubeconfig"
}
module "reference" {
  source            = "../../modules/reference-platform"
  providers         = { helm = helm, kubernetes = kubernetes, helm.observation = helm.observation, kubernetes.observation = kubernetes.observation }
  stage             = var.stage
  environment_id    = var.environment_id
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  storage           = var.storage
  observation       = var.observation
  prerequisites     = var.prerequisites
  external          = var.external
}
output "handoff" { value = module.reference.handoff }

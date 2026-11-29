# One-shot jobs have stable state owners and are never part of the toggle.
# The saved-plan controller additionally requires a durable phase receipt.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm = { source = "hashicorp/helm", version = "= 2.17.0" }
  }
}
variable "phase" {
  type = string
  validation {
    condition     = contains(["database", "partner"], var.phase)
    error_message = "Only isolated eSignet database or partner initialization is allowed."
  }
}
variable "environment_id" { type = string }
variable "artifacts" {
  type = object({
    chart_path        = string
    input             = object({ path = string, sha256 = string })
    lock_path         = string
    postrenderer_path = string
  })
}
locals {
  release = var.phase == "database" ? "postgres-init-esignet" : "esignet-partner-onboarder"
}
module "release" {
  source            = "../mosip-release"
  layer             = "esignet"
  release           = local.release
  namespace         = "esignet"
  environment_id    = var.environment_id
  chart_path        = var.artifacts.chart_path
  input_path        = var.artifacts.input.path
  input_sha256      = var.artifacts.input.sha256
  lock_path         = var.artifacts.lock_path
  postrenderer_path = var.artifacts.postrenderer_path
}

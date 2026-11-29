# Independent module addresses preserve every existing MOSIP owner. The same
# capability can be composed by a future agreed hackathon application selection.
variable "esignet" {
  description = "Optional protected artifact handoff. Retain it when disabling an already installed capability."
  type = object({
    stage             = string
    chart_paths       = map(string)
    inputs            = map(object({ path = string, sha256 = string }))
    retained          = object({ path = string, sha256 = string })
    lock_path         = string
    postrenderer_path = string
    storage_class     = string
    initialization    = optional(object({ path = string, sha256 = string }))
  })
  default = null
}
resource "terraform_data" "esignet_contract" {
  lifecycle {
    precondition {
      condition     = !module.environment.contract.esignet_enabled || var.esignet != null
      error_message = "Enabling eSignet requires its reviewed compiled artifact handoff."
    }
  }
}
module "esignet" {
  count          = var.esignet == null ? 0 : 1
  source         = "../../modules/esignet"
  enabled        = module.environment.contract.esignet_enabled
  environment_id = var.configuration.environment_id
  domain         = module.environment.contract.domain
  stage          = var.esignet.stage
  artifacts      = var.esignet
  depends_on     = [module.applications, terraform_data.esignet_contract]
}
output "esignet" {
  value = var.esignet == null ? null : module.esignet[0].handoff
}

variable "esignet_initializers" {
  description = "Persistent one-shot owners. Add database, then partner under separate guarded saved plans; never replay shared IAM initialization."
  type = map(object({
    chart_path        = string
    input             = object({ path = string, sha256 = string })
    lock_path         = string
    postrenderer_path = string
  }))
  default = {}
  validation {
    condition     = alltrue([for phase in keys(var.esignet_initializers) : contains(["database", "partner"], phase)])
    error_message = "Only the isolated eSignet database and partner initializer owners are supported."
  }
}
module "esignet_initializers" {
  for_each       = var.esignet_initializers
  source         = "../../modules/esignet-initializer"
  phase          = each.key
  environment_id = var.configuration.environment_id
  artifacts      = each.value
  depends_on     = [module.esignet]
}

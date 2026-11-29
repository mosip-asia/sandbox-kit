terraform {
  required_version = "= 1.16.0"
  backend "s3" {}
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

output "contract" {
  value = module.environment.contract
}

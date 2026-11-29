terraform {
  required_version = "= 1.16.0"
  backend "local" {}
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 5.92.0" }
  }
}
variable "config_path" { type = string }
module "kit" {
  source      = "../modules/kit-environments"
  config_path = var.config_path
}
variable "account_id" { type = string }
variable "region" { type = string }
variable "aws_profile" { type = string }
variable "environment_id" {
  type = string
  validation {
    condition = (
      var.account_id == module.kit.aws.account_id &&
      var.region == module.kit.aws.region &&
      var.aws_profile == module.kit.aws.profile &&
      contains(keys(module.kit.environments), var.environment_id)
    )
    error_message = "Inputs must match the registered config and environment."
  }
}
provider "aws" {
  region              = var.region
  profile             = var.aws_profile
  allowed_account_ids = [var.account_id]
}
module "key" {
  source         = "../modules/chain-protected-key"
  account_id     = var.account_id
  environment_id = var.environment_id
}
output "kms_key_arn" { value = module.key.kms_key_arn }

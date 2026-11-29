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
variable "bucket_name" { type = string }
variable "kms_key_arn" { type = string }
locals {
  state_bucket_name = module.kit.aws.state_bucket
  shared_base_id    = module.kit.shared_base_id
}
provider "aws" {
  region              = var.region
  profile             = var.aws_profile
  allowed_account_ids = [var.account_id]
}
module "store" {
  source                      = "../modules/chain-protected-store"
  account_id                  = var.account_id
  region                      = var.region
  bucket_name                 = var.bucket_name
  state_bucket_name           = local.state_bucket_name
  shared_base_id              = local.shared_base_id
  environment_id              = var.environment_id
  runner_role_name            = module.kit.environment_role_names[var.environment_id]
  registered_runner_role_name = module.kit.environment_role_names[var.environment_id]
  kms_key_arn                 = var.kms_key_arn
  reader_role_names           = module.kit.aws.store_reader_roles
}

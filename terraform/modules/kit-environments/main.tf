# Declared Kit environments, read from the repository's sandbox-kit.config.json (D6).
# Data only: no providers and no resources. Gated modules call it so that an
# environment is accepted only when the reviewed file declares it, with its domain.
terraform {
  required_version = "= 1.16.0"
}

variable "config_path" {
  type        = string
  default     = null
  description = "Override for tests; defaults to sandbox-kit.config.json at the repository root."
}

locals {
  config = jsondecode(file(coalesce(var.config_path, "${path.module}/../../../sandbox-kit.config.json")))
  environments = { for id, env in local.config.environments : id => {
    profile             = env.profile
    size                = env.size
    dns_suffix          = try(env.dns_suffix, local.config.dns.dns_suffix)
    domain              = "${id}.${try(env.dns_suffix, local.config.dns.dns_suffix)}"
    tls_mode            = try(env.tls.mode, "provided")
    esignet_captcha     = try(env.esignet.captcha, false)
    mosip_captcha       = try(env.mosip_captcha, false)
    dns_records         = try(env.dns_records, false)
    public_applications = try(env.public_access.applications, [])
    # The names the capacity stage manages (the Python helper kit_environments.dns_record_names derives the same list).
    dns_names = concat(["${id}.${try(env.dns_suffix, local.config.dns.dns_suffix)}", "*.${id}.${try(env.dns_suffix, local.config.dns.dns_suffix)}"],
    env.profile == "rdi-reference" ? ["iam-observ.${id}.${try(env.dns_suffix, local.config.dns.dns_suffix)}", "rancher.${id}.${try(env.dns_suffix, local.config.dns.dns_suffix)}"] : [])
  } }
  references = [for id, env in local.environments : id if env.profile == "rdi-reference"]
  # The environment that selects public access, whatever its profile (the validator allows at most one).
  publics = [for id, env in local.environments : id if length(env.public_applications) > 0]

  # Optional settings and their defaults. These mirror scripts/implementation/kit_environments.py
  # (DEFAULT_*); tests/test_kit_terraform_config.py fails if the two ever differ.
  # The aws section is required in the checked-in file (the Python validation enforces it); small test
  # fixtures may omit it, in which case these outputs are null.
  aws = try({
    account_id         = local.config.aws.account_id
    region             = local.config.aws.region
    state_bucket       = try(local.config.aws.state_bucket, "mosip-sandbox-kit-tfstate-${local.config.aws.account_id}-${local.config.aws.region}")
    profile            = try(local.config.aws.profile, "sandbox-a")
    store_reader_roles = try(local.config.aws.store_reader_roles, [])
  }, null)
  # An AMI id is regional. Only ap-south-1 has a reviewed default; elsewhere the config must state compute.ami_id.
  ami_id = try(local.config.compute.ami_id, try(local.config.aws.region, "") == "ap-south-1" ? "ami-065d2b03fb493085a" : null)
}

output "environments" {
  description = "Declared environments by id: profile, size, dns_suffix, domain, tls_mode, esignet_captcha, mosip_captcha, dns_records."
  value       = local.environments
}

output "dns" {
  description = "The Route 53 hosted zone (null when the config states none) that environments with dns_records manage their records in."
  value       = { hosted_zone_id = try(local.config.dns.hosted_zone_id, null) }
}

output "reference" {
  description = "The single rdi-reference environment, or null when none or several are declared."
  value       = length(local.references) == 1 ? merge(local.environments[local.references[0]], { id = local.references[0] }) : null
}

output "public" {
  description = "The single environment that selects public access, or null when none or several are declared."
  value       = length(local.publics) == 1 ? merge(local.environments[local.publics[0]], { id = local.publics[0] }) : null
}

output "aws" {
  description = "Registered AWS scope: account_id, region, state_bucket and the local profile name."
  value       = local.aws
}

output "compute" {
  description = "ami_id is the reviewed AMI for the registered region (null when the config does not state one)."
  value       = { ami_id = local.ami_id }
}

output "shared_base_id" {
  description = "The shared base identity (default sandboxkit)."
  value       = try(local.config.shared_base.id, "sandboxkit")
}

output "github_repository" {
  value = try(local.config.github.repository, null)
}

# Fixed deployed IAM role naming convention, mirrored by kit_environments.identifiers().
output "environment_role_names" {
  value = { for id in keys(local.environments) : id => "sandboxkit-actions-env-${id}" }
}

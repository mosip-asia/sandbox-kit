terraform {
  required_version = "= 1.16.0"
  backend "s3" {}
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 5.92.0" }
  }
}

variable "aws_profile" {
  type = string
  validation {
    condition     = length(trimspace(var.aws_profile)) > 0
    error_message = "Supply an explicit AWS profile; default-profile fallback is not permitted."
  }
}
variable "account_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "Supply the verified target account."
  }
}
variable "region" { type = string }
variable "access_configuration" {
  description = "Explicit non-secret network/AMI/VPN inputs validated by shared-access."
  type        = any
}

provider "aws" {
  profile             = var.aws_profile
  region              = var.region
  allowed_account_ids = [var.account_id]
  default_tags {
    tags = {
      ManagedBy              = "mosip-sandbox-kit", KitOwner = "shared-base"
      created-by-sandbox-kit = "true", sandbox-kit-environment = "shared-sandbox-kit"
    }
  }
}

variable "shared_base_id" {
  type = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,38}[a-z0-9]$", var.shared_base_id))
    error_message = "Use a 2-40 character shared-base identity independent of profile or environment."
  }
}

variable "shared_vms" {
  description = "Non-secret machine groups, validated by host-contract; includes any access or runner VMs."
  type        = any
  validation {
    condition = try(length(keys(var.shared_vms)) == 1 && var.shared_vms.wireguard.count == 1 &&
    toset(var.shared_vms.wireguard.roles) == toset(["wireguard"]) && length(var.shared_vms.wireguard.data_disks) == 0, false)
    error_message = "This first shared-access adapter owns exactly one wireguard group/VM, with root storage and no extra data disks."
  }
}

module "hosts" {
  source = "../../modules/host-contract"
  prefix = "shared-${var.shared_base_id}"
  groups = var.shared_vms
}

module "access" {
  source         = "../../modules/shared-access"
  shared_base_id = var.shared_base_id
  host           = var.shared_vms.wireguard
  configuration  = var.access_configuration
}

variable "egress_configuration" {
  description = "Managed NAT proposal. Enabling or disabling requires a reviewed shared-base plan and billing approval."
  type        = object({ enabled = bool, public_subnet_key = string })
  default     = { enabled = false, public_subnet_key = "0" }
}

module "egress" {
  source                 = "../../modules/shared-egress"
  shared_base_id         = var.shared_base_id
  enabled                = var.egress_configuration.enabled
  public_subnet_id       = module.access.handoff.public_subnet_ids[var.egress_configuration.public_subnet_key]
  private_route_table_id = module.access.handoff.private_route_table_id
  depends_on             = [module.access]
}

output "contract" {
  value = {
    shared_base_id = var.shared_base_id
    state_key      = "shared/${var.shared_base_id}/base/terraform.tfstate"
    inventory      = module.hosts.inventory
    resource_handoff = merge(module.access.handoff, {
      nat_gateways            = module.egress.inventory.nat_gateways
      elastic_ips             = module.access.handoff.elastic_ips + module.egress.inventory.elastic_ips
      private_internet_egress = var.egress_configuration.enabled ? "managed NAT; shared-base owned" : "not provisioned; must be reviewed before foundation nodes are deployed"
    })
    egress               = module.egress.inventory
    deployment_available = false
  }
}

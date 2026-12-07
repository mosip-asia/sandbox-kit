terraform {
  required_version = "= 1.16.0"
  backend "s3" {}
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 5.92.0" }
  }
}

# The AWS scope is the one registered in sandbox-kit.config.json (aws.account_id, aws.region, aws.profile).
provider "aws" {
  profile             = module.kit.aws.profile
  region              = module.kit.aws.region
  allowed_account_ids = [module.kit.aws.account_id]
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

variable "foundation" {
  description = "Explicit foundation plan inputs. vpn_cidr is the shared WireGuard host's translated private /32, not the tunnel network. Null retains the configuration-only skeleton. Public key only; no private key in state."
  type = object({
    vpc_id            = string
    private_subnet_id = string
    availability_zone = string
    vpn_cidr          = string
    ssh_public_key    = string
  })
  default = null
}

# Supplied only by the reviewed public-entry lifecycle after validating the
# shared-base handoff. Publishing is a later, separately reviewed step.
variable "public_entry" {
  type = object({
    public_subnet_ids = list(string)
    publish_dns       = bool
    smoke_source_cidr = optional(string)
    vpc_id            = optional(string)
  })
  default = null
  validation {
    condition     = var.public_entry == null || var.foundation != null || var.public_entry.smoke_source_cidr != null
    error_message = "Only the DNS-free permission smoke can run without a concrete foundation."
  }
  validation {
    condition     = var.public_entry == null || (local.public_enabled && try(contains(["rdi-reference", "hackathon"], local.environment.profile) && local.environment.dns_records, false))
    error_message = "A reviewed public entry requires the registered application allowlist and a supported profile and managed DNS."
  }
}

locals {
  environment          = try(module.kit.environments[var.configuration.environment_id], null)
  public_enabled       = length(try(local.environment.public_applications, [])) > 0
  public_entry_enabled = local.public_enabled && var.public_entry != null
}

resource "aws_key_pair" "foundation" {
  count      = var.foundation == null ? 0 : 1
  key_name   = "sandboxkit-${var.configuration.environment_id}-foundation"
  public_key = var.foundation.ssh_public_key
  tags       = module.environment.contract.tags
}

resource "aws_security_group" "foundation" {
  count       = var.foundation == null ? 0 : 1
  name        = "sandboxkit-${var.configuration.environment_id}-foundation"
  description = "Isolated foundation harness; internal node/service traffic and private VPN administration"
  vpc_id      = var.foundation.vpc_id
  # All members belong to this environment; no public ingress. Service-level
  # permissions remain a platform acceptance check before application deployment.
  ingress {
    protocol  = "-1"
    from_port = 0
    to_port   = 0
    self      = true
  }
  dynamic "ingress" {
    for_each = toset([22, 80, 443, 6443, 9345])
    content {
      protocol    = "tcp"
      from_port   = ingress.value
      to_port     = ingress.value
      cidr_blocks = [var.foundation.vpn_cidr]
    }
  }
  egress {
    protocol    = "-1"
    from_port   = 0
    to_port     = 0
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = module.environment.contract.tags
  lifecycle {
    precondition {
      condition     = try(module.kit.environments[var.configuration.environment_id].profile == var.configuration.profile && module.kit.environments[var.configuration.environment_id].domain == "${var.configuration.environment_id}.${var.configuration.dns_suffix}", false) && can(cidrnetmask(var.foundation.vpn_cidr)) && can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.).*/32$", var.foundation.vpn_cidr))
      error_message = "The foundation is restricted to an environment declared in sandbox-kit.config.json, with its declared profile and domain, and the shared WireGuard host's translated private /32 source."
    }
    precondition {
      condition     = !local.public_enabled || try(contains(["rdi-reference", "hackathon"], local.environment.profile) && local.environment.dns_records == true, false)
      error_message = "Public entry requires the rdi-reference or hackathon profile and managed environment DNS."
    }
  }
}

module "foundation" {
  count          = var.foundation == null ? 0 : 1
  source         = "../../modules/foundation-hosts"
  environment_id = var.configuration.environment_id
  ami_id         = module.kit.compute.ami_id
  groups         = var.configuration.environment_vms
  key_name       = aws_key_pair.foundation[0].key_name
  tags           = module.environment.contract.tags
  placement = { for group in keys(var.configuration.environment_vms) : group => {
    subnet_id          = var.foundation.private_subnet_id
    availability_zone  = var.foundation.availability_zone
    security_group_ids = concat([aws_security_group.foundation[0].id], local.public_entry_enabled && try(var.public_entry.smoke_source_cidr, null) == null && group == "main-support" ? [module.public_entry.support_security_group_id] : [])
    public_ipv4        = false
  } }
}

module "public_entry" {
  source              = "../../modules/public-entry"
  applications        = local.public_entry_enabled ? local.environment.public_applications : []
  publish_dns         = try(var.public_entry.publish_dns, false)
  smoke_source_cidr   = try(var.public_entry.smoke_source_cidr, null)
  environment_id      = var.configuration.environment_id
  profile             = var.configuration.profile
  dns_suffix          = var.configuration.dns_suffix
  public_zone_id      = try(module.kit.dns.hosted_zone_id, "")
  vpc_id              = try(var.foundation.vpc_id, var.public_entry.vpc_id, "")
  public_subnet_ids   = try(var.public_entry.public_subnet_ids, [])
  support_instance_id = try(module.foundation[0].inventory.hosts["${var.configuration.environment_id}-main-support-1"].id, "")
  support_private_ip  = try(module.foundation[0].inventory.hosts["${var.configuration.environment_id}-main-support-1"].private_ip, "")
  tags                = module.environment.contract.tags
}

# The environment's DNS names point at its support hosts' private addresses, so pods and operators resolve every
# service name (postgres.<domain>, minio.<domain>, and so on). The apex and wildcard go to the main support host; the
# reference profile's iam-observ and rancher names go to its observation support host. Managed here, from
# sandbox-kit.config.json (dns.hosted_zone_id and environments.<id>.dns_records), and removed with the machines.
# allow_overwrite adopts records an operator made by hand before the Kit managed them.
locals {
  dns_managed = var.foundation != null && try(local.environment.dns_records, false)
  dns_names = local.dns_managed ? { for name in local.environment.dns_names :
    (name == local.environment.domain ? "apex" : startswith(name, "*.") ? "wildcard" : split(".", name)[0]) => {
      name = name
      host = "${var.configuration.environment_id}-${contains(["iam-observ", "rancher"], split(".", name)[0]) ? "observ" : "main"}-support-1"
    }
  } : {}
}

resource "aws_route53_record" "environment" {
  for_each        = local.dns_names
  zone_id         = module.kit.dns.hosted_zone_id
  name            = each.value.name
  type            = "A"
  ttl             = 60
  records         = [module.foundation[0].inventory.hosts[each.value.host].private_ip]
  allow_overwrite = true
  lifecycle {
    precondition {
      condition     = module.kit.dns.hosted_zone_id != null
      error_message = "An environment with dns_records needs dns.hosted_zone_id in sandbox-kit.config.json."
    }
  }
}

output "foundation_inventory" {
  value = var.foundation == null ? null : module.foundation[0].inventory
}

output "contract" {
  value = module.environment.contract
}

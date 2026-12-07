terraform {
  required_version = "= 1.16.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 5.92.0" }
  }
}

# The machines layer calls this module only for the registered RDI application
# selection. Its caller attaches the returned target security group only to the
# reviewed Main support host; public DNS publication remains separately gated.
variable "applications" {
  type    = list(string)
  default = []
  validation {
    condition     = length(distinct(var.applications)) == length(var.applications) && (length(var.applications) == 0 || contains(var.applications, "register-id")) && alltrue([for app in var.applications : contains(["register-id", "iam"], app)])
    error_message = "Only distinct, explicitly approved public applications are allowed."
  }
}
variable "publish_dns" {
  description = "Publish only after the target security group and isolated listener have been installed and verified."
  type        = bool
  default     = false
}
variable "smoke_source_cidr" {
  description = "Optional public IPv4 /32 for a DNS-free register smoke test."
  type        = string
  default     = null
  validation {
    condition = var.smoke_source_cidr == null || try(
      cidrhost(var.smoke_source_cidr, 0) == trimsuffix(var.smoke_source_cidr, "/32") &&
      endswith(var.smoke_source_cidr, "/32") &&
      can(cidrnetmask(var.smoke_source_cidr)) &&
      !can(regex("^(0[.]|10[.]|100[.]([6-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.]|169[.]254[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|192[.]168[.]|2(2[4-9]|[3-5][0-9])[.])", var.smoke_source_cidr)),
      false
    )
    error_message = "The smoke source must be a public IPv4 /32."
  }
}
variable "environment_id" { type = string }
variable "profile" { type = string }
variable "dns_suffix" { type = string }
variable "public_zone_id" { type = string }
variable "vpc_id" { type = string }
variable "public_subnet_ids" { type = list(string) }
variable "support_instance_id" { type = string }
variable "support_private_ip" { type = string }
variable "tags" { type = map(string) }

locals {
  enabled    = length(var.applications) > 0
  smoke_only = var.smoke_source_cidr != null
  domain     = "${var.environment_id}.${var.dns_suffix}"
  name       = "sbk-public-${substr(sha256(var.environment_id), 0, 12)}"
  # Only the exact approved application names enter the public zone.
  public_names  = local.enabled && var.publish_dns ? toset(["register.${local.domain}", "iam.${local.domain}"]) : toset([])
  private_names = local.smoke_only ? toset([]) : local.public_names
}

resource "terraform_data" "scope" {
  count = local.enabled ? 1 : 0
  input = local.domain
  lifecycle {
    precondition {
      condition = (contains(["rdi-reference", "hackathon"], var.profile) &&
        can(regex("^[a-z][a-z0-9-]{0,38}[a-z0-9]$", var.environment_id)) &&
        length(local.domain) <= 240 && length(split(".", var.dns_suffix)) >= 2 &&
        alltrue([for part in split(".", var.dns_suffix) : length(part) <= 63 && can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", part))]) &&
        can(regex("^Z[A-Z0-9]{8,31}$", var.public_zone_id)) &&
        can(regex("^vpc-[0-9a-f]{8}([0-9a-f]{9})?$", var.vpc_id)) &&
        length(var.public_subnet_ids) >= 1 && length(distinct(var.public_subnet_ids)) == length(var.public_subnet_ids) &&
        alltrue([for subnet in var.public_subnet_ids : can(regex("^subnet-[0-9a-f]{8}([0-9a-f]{9})?$", subnet))]) &&
        try(var.tags.KitEnvironment == var.environment_id && var.tags.ManagedBy == "mosip-sandbox-kit" &&
      var.tags["created-by-sandbox-kit"] == "true" && var.tags["sandbox-kit-environment"] == "${var.environment_id}-sandbox-kit", false))
      error_message = "Public entry requires a scoped environment of a supported profile, validated network inputs and ownership tags."
    }
  }
}

# Keep this separate from the security-group identity so a newly created
# support instance can attach that group before its own ID and IP are known.
resource "terraform_data" "target_scope" {
  count = local.enabled && !local.smoke_only ? 1 : 0
  input = var.support_instance_id
  lifecycle {
    precondition {
      condition = (can(regex("^i-[0-9a-f]{8}([0-9a-f]{9})?$", var.support_instance_id)) &&
        can(cidrnetmask("${var.support_private_ip}/32")) &&
      can(regex("^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.])", var.support_private_ip)))
      error_message = "The public entry target must be a concrete private support instance."
    }
  }
  depends_on = [terraform_data.scope]
}

resource "aws_security_group" "entry" {
  count       = local.enabled ? 1 : 0
  name        = "${local.name}-entry"
  description = "Public HTTPS only for the reviewed environment entry point"
  vpc_id      = var.vpc_id
  tags        = merge(var.tags, { Name = "${local.name}-entry" })
  depends_on  = [terraform_data.scope]
}
resource "aws_security_group" "target" {
  count       = local.enabled && !local.smoke_only ? 1 : 0
  name        = "${local.name}-target"
  description = "Attach only to Main support; accepts the isolated entry listener"
  vpc_id      = var.vpc_id
  tags        = merge(var.tags, { Name = "${local.name}-target" })
  depends_on  = [terraform_data.scope]
}
resource "aws_vpc_security_group_ingress_rule" "entry_https" {
  # The load balancer has a resolvable AWS name even before our DNS aliases
  # exist. Keep its public port closed during the preparation stage too.
  count             = local.enabled && (var.publish_dns || var.smoke_source_cidr != null) ? 1 : 0
  security_group_id = aws_security_group.entry[0].id
  cidr_ipv4         = coalesce(var.smoke_source_cidr, "0.0.0.0/0")
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  tags              = var.tags
}
resource "aws_vpc_security_group_egress_rule" "entry_to_support" {
  count             = local.enabled && !local.smoke_only ? 1 : 0
  security_group_id = aws_security_group.entry[0].id
  cidr_ipv4         = "${var.support_private_ip}/32"
  ip_protocol       = "tcp"
  from_port         = 8443
  to_port           = 8443
  tags              = var.tags
  depends_on        = [terraform_data.target_scope]
}
resource "aws_vpc_security_group_ingress_rule" "support_from_entry" {
  count                        = local.enabled && !local.smoke_only ? 1 : 0
  security_group_id            = aws_security_group.target[0].id
  referenced_security_group_id = aws_security_group.entry[0].id
  ip_protocol                  = "tcp"
  from_port                    = 8443
  to_port                      = 8443
  tags                         = var.tags
}

resource "aws_lb" "entry" {
  count                            = local.enabled ? 1 : 0
  name                             = local.name
  internal                         = false
  load_balancer_type               = "network"
  ip_address_type                  = "ipv4"
  subnets                          = var.public_subnet_ids
  security_groups                  = [aws_security_group.entry[0].id]
  enable_cross_zone_load_balancing = true
  enable_deletion_protection       = false
  tags                             = merge(var.tags, { Name = local.name })
  depends_on                       = [terraform_data.scope]
}
resource "aws_lb_target_group" "entry" {
  count       = local.enabled ? 1 : 0
  name        = local.name
  port        = 8443
  protocol    = "TCP"
  target_type = "instance"
  vpc_id      = var.vpc_id
  health_check {
    enabled  = true
    protocol = "TCP"
    port     = "traffic-port"
  }
  tags       = var.tags
  depends_on = [terraform_data.target_scope]
}
resource "aws_lb_target_group_attachment" "support" {
  count            = local.enabled && !local.smoke_only ? 1 : 0
  target_group_arn = aws_lb_target_group.entry[0].arn
  target_id        = var.support_instance_id
  port             = 8443
}
resource "aws_lb_listener" "https" {
  count             = local.enabled ? 1 : 0
  load_balancer_arn = aws_lb.entry[0].arn
  port              = 443
  protocol          = "TCP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.entry[0].arn
  }
}

resource "aws_route53_record" "public" {
  for_each = local.public_names
  zone_id  = var.public_zone_id
  name     = each.value
  type     = "A"
  alias {
    name                   = aws_lb.entry[0].dns_name
    zone_id                = aws_lb.entry[0].zone_id
    evaluate_target_health = false
  }
  depends_on = [aws_lb_listener.https, aws_vpc_security_group_ingress_rule.entry_https, aws_route53_record.private]
}

# Exact-name private zones avoid shadowing other names in the environment domain.
resource "aws_route53_zone" "private" {
  for_each = local.private_names
  name     = each.value
  vpc {
    vpc_id = var.vpc_id
  }
  tags = var.tags
  lifecycle {
    precondition {
      condition     = var.vpc_id != ""
      error_message = "VPC ID is required for private hosted zone"
    }
  }
}

# Private DNS records for register.<domain> pointing to private Main support address
resource "aws_route53_record" "private" {
  for_each   = local.private_names
  zone_id    = aws_route53_zone.private[each.key].id
  name       = each.value
  type       = "A"
  ttl        = 300
  records    = [var.support_private_ip]
  depends_on = [aws_route53_zone.private]
}

output "support_security_group_id" {
  description = "Attach only to the reviewed Main support instance before publishing the public aliases."
  value       = try(aws_security_group.target[0].id, null)
}

output "private_hosted_zone_ids" {
  description = "Private hosted zones for the exact approved public names."
  value       = { for name, zone in aws_route53_zone.private : name => zone.id }
}

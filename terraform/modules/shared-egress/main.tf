terraform {
  required_version = "= 1.16.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 5.92.0" }
  }
}

# One shared-base owner for the private route, gateway and public address.
# Disabling this module deletes all three; stopping EC2 does not stop NAT billing.
variable "enabled" {
  type    = bool
  default = false
}
variable "shared_base_id" { type = string }
variable "public_subnet_id" { type = string }
variable "private_route_table_id" { type = string }

resource "aws_eip" "nat" {
  count  = var.enabled ? 1 : 0
  domain = "vpc"
  tags   = { Name = "sandboxkit-${var.shared_base_id}-nat", KitSharedBase = var.shared_base_id }
}

resource "aws_nat_gateway" "shared" {
  count             = var.enabled ? 1 : 0
  allocation_id     = aws_eip.nat[0].id
  subnet_id         = var.public_subnet_id
  connectivity_type = "public"
  tags              = { Name = "sandboxkit-${var.shared_base_id}-nat", KitSharedBase = var.shared_base_id }
}

resource "aws_route" "private_internet" {
  count                  = var.enabled ? 1 : 0
  route_table_id         = var.private_route_table_id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.shared[0].id
}

output "inventory" {
  value = {
    enabled               = var.enabled
    vm_count              = 0
    nat_gateways          = var.enabled ? 1 : 0
    elastic_ips           = var.enabled ? 1 : 0
    private_default_route = var.enabled
    pause_stops_billing   = false
    cleanup               = "Set enabled=false and review/apply the shared-base plan after checking all dependent environments."
    availability          = "Single gateway for the initial sandbox test; not zone-independent egress."
  }
}

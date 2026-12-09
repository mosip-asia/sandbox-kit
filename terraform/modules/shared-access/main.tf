terraform {
  required_version = "= 1.16.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 5.92.0" }
  }
}

variable "shared_base_id" { type = string }
variable "host" {
  type = object({ instance_type = string, root_disk_gib = number })
}
variable "configuration" {
  description = "Explicit non-secret shared access inputs. Peer private keys are generated only on the host."
  type = object({
    ami_id               = string
    availability_zones   = list(string)
    network_cidr         = string
    public_subnet_cidrs  = list(string)
    private_subnet_cidrs = list(string)
    vpn_cidr             = string
    udp_port             = number
    mtu                  = number
  })
  validation {
    condition = (can(regex("^ami-[0-9a-f]+$", var.configuration.ami_id)) &&
      length(var.configuration.availability_zones) > 0 &&
      length(var.configuration.public_subnet_cidrs) == length(var.configuration.availability_zones) &&
    length(var.configuration.private_subnet_cidrs) == length(var.configuration.availability_zones))
    error_message = "Supply a pinned AMI and one public/private subnet pair per declared availability zone."
  }
  validation {
    condition = (alltrue([for cidr in concat([var.configuration.network_cidr, var.configuration.vpn_cidr], var.configuration.public_subnet_cidrs, var.configuration.private_subnet_cidrs) :
      can(cidrnetmask(cidr))
      ]) && var.configuration.udp_port >= 1 && var.configuration.udp_port <= 65535 &&
      var.configuration.udp_port == floor(var.configuration.udp_port) &&
    var.configuration.mtu >= 1280 && var.configuration.mtu <= 1420 && var.configuration.mtu == floor(var.configuration.mtu))
    error_message = "Use valid IPv4 CIDRs, a valid integer UDP port, and an integer MTU from 1280 to 1420."
  }

}

locals {
  name    = "sandboxkit-${var.shared_base_id}"
  subnets = concat(var.configuration.public_subnet_cidrs, var.configuration.private_subnet_cidrs)
  cidr_ranges = { for cidr in distinct(concat(local.subnets, [var.configuration.network_cidr, var.configuration.vpn_cidr])) : cidr => {
    first = try(sum([for i, octet in split(".", cidrhost(cidr, 0)) : tonumber(octet) * pow(256, 3 - i)]), -1)
    last  = try(sum([for i, octet in split(".", cidrhost(cidr, -1)) : tonumber(octet) * pow(256, 3 - i)]), -1)
  } }
}

data "aws_ami" "selected" {
  owners = ["099720109477"]
  filter {
    name   = "image-id"
    values = [var.configuration.ami_id]
  }
  filter {
    name   = "architecture"
    values = ["x86_64"]
  }
}

data "aws_ec2_instance_type" "selected" {
  instance_type = var.host.instance_type
}

resource "aws_vpc" "shared" {
  cidr_block           = var.configuration.network_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = local.name, KitSharedBase = var.shared_base_id }
  lifecycle {
    precondition {
      condition = (alltrue([for cidr in concat(var.configuration.public_subnet_cidrs, var.configuration.private_subnet_cidrs) :
        local.cidr_ranges[cidr].first >= local.cidr_ranges[var.configuration.network_cidr].first &&
        local.cidr_ranges[cidr].last <= local.cidr_ranges[var.configuration.network_cidr].last
        ]) && (local.cidr_ranges[var.configuration.vpn_cidr].last < local.cidr_ranges[var.configuration.network_cidr].first ||
      local.cidr_ranges[var.configuration.vpn_cidr].first > local.cidr_ranges[var.configuration.network_cidr].last))
      error_message = "All subnets must belong to the VPC; the VPN address range must not overlap it."
    }
    precondition {
      condition = alltrue(flatten([for i, a in local.subnets : [for j, b in local.subnets :
        i == j || local.cidr_ranges[a].last < local.cidr_ranges[b].first || local.cidr_ranges[a].first > local.cidr_ranges[b].last
      ]]))
      error_message = "Public/private subnet CIDRs must not overlap."
    }
  }
}

resource "aws_internet_gateway" "shared" {
  vpc_id = aws_vpc.shared.id
  tags   = { Name = "${local.name}-igw", KitSharedBase = var.shared_base_id }
}

resource "aws_subnet" "public" {
  for_each                = { for i, cidr in var.configuration.public_subnet_cidrs : tostring(i) => cidr }
  vpc_id                  = aws_vpc.shared.id
  cidr_block              = each.value
  availability_zone       = var.configuration.availability_zones[tonumber(each.key)]
  map_public_ip_on_launch = false
  tags                    = { Name = "${local.name}-public-${each.key}", KitSharedBase = var.shared_base_id }
}

resource "aws_subnet" "private" {
  for_each          = { for i, cidr in var.configuration.private_subnet_cidrs : tostring(i) => cidr }
  vpc_id            = aws_vpc.shared.id
  cidr_block        = each.value
  availability_zone = var.configuration.availability_zones[tonumber(each.key)]
  tags              = { Name = "${local.name}-private-${each.key}", KitSharedBase = var.shared_base_id }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.shared.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.shared.id
  }
  tags = { Name = "${local.name}-public", KitSharedBase = var.shared_base_id }
}
resource "aws_route_table_association" "public" {
  for_each       = aws_subnet.public
  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.shared.id
  tags   = { Name = "${local.name}-private-no-internet", KitSharedBase = var.shared_base_id }
}
resource "aws_route_table_association" "private" {
  for_each       = aws_subnet.private
  subnet_id      = each.value.id
  route_table_id = aws_route_table.private.id
}

resource "aws_security_group" "wireguard" {
  name   = "${local.name}-wireguard"
  vpc_id = aws_vpc.shared.id
  ingress {
    description = "Authenticated WireGuard peers; GitHub-hosted runner source addresses vary"
    protocol    = "udp"
    from_port   = var.configuration.udp_port
    to_port     = var.configuration.udp_port
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    protocol    = "-1"
    from_port   = 0
    to_port     = 0
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Name = "${local.name}-wireguard", KitSharedBase = var.shared_base_id }
}

resource "aws_iam_role" "host" {
  name = "${local.name}-access-host"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" }
  }] })
  tags = { KitSharedBase = var.shared_base_id }
}
resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.host.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}
resource "aws_iam_instance_profile" "host" {
  name = "${local.name}-access-host"
  role = aws_iam_role.host.name
}

resource "aws_instance" "wireguard" {
  ami                         = data.aws_ami.selected.id
  instance_type               = var.host.instance_type
  subnet_id                   = aws_subnet.public["0"].id
  vpc_security_group_ids      = [aws_security_group.wireguard.id]
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.host.name
  source_dest_check           = false
  user_data_replace_on_change = true
  user_data = templatefile("${path.module}/wireguard-user-data.sh.tftpl", {
    network_cidr = var.configuration.network_cidr
    vpn_cidr     = var.configuration.vpn_cidr
    server_ip    = cidrhost(var.configuration.vpn_cidr, 1)
    runner_ip    = cidrhost(var.configuration.vpn_cidr, 2)
    udp_port     = var.configuration.udp_port
    mtu          = var.configuration.mtu
  })
  root_block_device {
    volume_size           = var.host.root_disk_gib
    volume_type           = "gp3"
    iops                  = 3000
    throughput            = 125
    encrypted             = true
    delete_on_termination = true
    tags = {
      Name                   = "${local.name}-wireguard-root", KitSharedBase = var.shared_base_id
      created-by-sandbox-kit = "true", sandbox-kit-environment = "shared-sandbox-kit"
    }
  }
  dynamic "credit_specification" {
    for_each = startswith(var.host.instance_type, "t3") || startswith(var.host.instance_type, "t2.") ? [1] : []
    content { cpu_credits = "standard" }
  }
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
  tags       = { Name = "${local.name}-wireguard", KitSharedBase = var.shared_base_id, KitRole = "wireguard" }
  depends_on = [aws_route_table_association.public, aws_iam_role_policy_attachment.ssm]
  lifecycle {
    prevent_destroy = true
    # This launch-time flag refreshes to false while the host is stopped and
    # its ephemeral public address is released. Do not replace a retained host
    # merely to restore the launch request. Resume/address checks are separate.
    ignore_changes = [associate_public_ip_address]
    precondition {
      condition     = contains(data.aws_ec2_instance_type.selected.supported_architectures, data.aws_ami.selected.architecture)
      error_message = "The instance type must support the pinned AMI architecture."
    }
  }
}

# The gateway keeps one address of its own, so stopping and starting it never changes the endpoint written into the runner secret or into issued VPN configs.
# Terraform owns the address and its association; Destroy never releases it while the gateway exists.
resource "aws_eip" "gateway" {
  domain = "vpc"
  tags   = { Name = "${local.name}-wireguard", KitSharedBase = var.shared_base_id, KitRole = "wireguard" }
}
resource "aws_eip_association" "gateway" {
  allocation_id = aws_eip.gateway.id
  instance_id   = aws_instance.wireguard.id
}

output "handoff" {
  value = {
    shared_base_id         = var.shared_base_id
    vpc_id                 = aws_vpc.shared.id
    network_cidr           = var.configuration.network_cidr
    public_subnet_ids      = { for key, subnet in aws_subnet.public : key => subnet.id }
    private_subnet_ids     = { for key, subnet in aws_subnet.private : key => subnet.id }
    private_route_table_id = aws_route_table.private.id
    wireguard_host = {
      instance_id       = aws_instance.wireguard.id
      public_ip         = aws_eip.gateway.public_ip
      private_ip        = aws_instance.wireguard.private_ip
      security_group_id = aws_security_group.wireguard.id
      root_volume_id    = aws_instance.wireguard.root_block_device[0].volume_id
      roles             = ["wireguard", "private-access"]
    }
    vm_counts               = { shared = 1, per_environment = 0, total_created_by_this_root = 1 }
    nat_gateways            = 0
    elastic_ips             = 1
    private_internet_egress = "not provisioned; must be reviewed before foundation nodes are deployed"
  }
}

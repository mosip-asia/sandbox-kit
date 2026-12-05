terraform {
  required_version = "= 1.16.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 5.92.0" }
  }
}

# Kit adapter extracted from Allen 44d1186 terraform/aws/main.tf's EC2 family.
# Shared networking/access remain outside this module. Infra's audited NFS/PG
# data disks have independent ownership and are never root or NFS-shared PG data.
variable "environment_id" {
  type = string
}
variable "groups" {
  type = any
}
variable "placement" {
  description = "Explicit placement per VM group; public IPv4 is an explicit plan input."
  type = map(object({
    subnet_id          = string, availability_zone = string
    security_group_ids = list(string), public_ipv4 = bool
  }))
}
variable "key_name" {
  description = "Existing EC2 key pair. Private key material is never a Terraform input."
  type        = string
}
variable "tags" {
  type    = map(string)
  default = {}
}
variable "ami_id" {
  description = "The reviewed Canonical Ubuntu 24.04 AMI for the registered region (compute.ami_id in sandbox-kit.config.json)."
  type        = string
  validation {
    condition     = can(regex("^ami-[0-9a-f]{8,17}$", var.ami_id))
    error_message = "Foundation requires an explicit AMI id: state compute.ami_id for a region without a reviewed default."
  }
}

module "hosts" {
  source = "../host-contract"
  prefix = var.environment_id
  groups = var.groups
}

locals {
  hosts = { for host in module.hosts.inventory.machines : host.name => host }
  disks = merge({}, [for name, host in local.hosts : {
    for index, disk in sort(keys(host.data_disks)) : "${name}/${disk}" => {
      host_name   = name, name = disk, group = host.group
      size_gib    = host.data_disks[disk].size_gib, type = host.data_disks[disk].type
      device_name = "/dev/sd${substr("fghijklmnop", index, 1)}"
    }
  }]...)
}

resource "aws_instance" "host" {
  for_each = local.hosts

  ami                         = var.ami_id
  instance_type               = each.value.instance_type
  key_name                    = var.key_name
  subnet_id                   = var.placement[each.value.group].subnet_id
  availability_zone           = var.placement[each.value.group].availability_zone
  vpc_security_group_ids      = var.placement[each.value.group].security_group_ids
  associate_public_ip_address = var.placement[each.value.group].public_ipv4
  # Required in RunInstances TagSpecifications; root_block_device.tags is applied after launch.
  volume_tags = merge(var.tags, { KitEnvironment = var.environment_id })

  root_block_device {
    volume_type           = "gp3"
    volume_size           = each.value.root_disk_gib
    encrypted             = true
    delete_on_termination = true
  }
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
  dynamic "credit_specification" {
    for_each = startswith(each.value.instance_type, "t3") || startswith(each.value.instance_type, "t2.") ? [1] : []
    content { cpu_credits = "standard" }
  }
  lifecycle {
    # Data volumes are attached later and own their tags. Do not reconcile their union here.
    ignore_changes = [volume_tags]
    precondition {
      condition     = length(var.placement[each.value.group].security_group_ids) > 0 && length(each.value.data_disks) <= 11
      error_message = "Every host needs explicit security groups and at most 11 separately owned data disks."
    }
  }
  tags = merge(var.tags, { Name = each.key, KitEnvironment = var.environment_id, KitRoles = join(",", each.value.roles) })
}

resource "aws_ebs_volume" "data" {
  for_each = local.disks

  availability_zone = var.placement[each.value.group].availability_zone
  size              = each.value.size_gib
  type              = each.value.type
  encrypted         = true
  tags = merge(var.tags, {
    Name    = "${each.value.host_name}-${each.value.name}", KitEnvironment = var.environment_id
    KitHost = each.value.host_name, KitDataRole = each.value.name
  })
}

resource "aws_volume_attachment" "data" {
  for_each = local.disks

  device_name  = each.value.device_name
  volume_id    = aws_ebs_volume.data[each.key].id
  instance_id  = aws_instance.host[each.value.host_name].id
  force_detach = false
}

output "inventory" {
  value = {
    status   = "planned_or_managed; runtime readiness is separate"
    vm_count = length(local.hosts)
    hosts = { for name, host in local.hosts : name => {
      id                 = aws_instance.host[name].id, private_ip = aws_instance.host[name].private_ip
      security_group_ids = aws_instance.host[name].vpc_security_group_ids
      instance_type      = host.instance_type, roles = host.roles
      root_disk_gib      = host.root_disk_gib, public_ipv4 = var.placement[host.group].public_ipv4
      data_disks = { for key, disk in local.disks : disk.name => {
        volume_id = aws_ebs_volume.data[key].id, size_gib = disk.size_gib, encrypted = true, retained = true
      } if disk.host_name == name }
    } }
  }
}

output "instance_security_groups" {
  description = "The security groups planned for each foundation host."
  value       = { for name, host in local.hosts : name => var.placement[host.group].security_group_ids }
}

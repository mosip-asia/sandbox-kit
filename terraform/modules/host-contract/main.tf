terraform {
  required_version = "= 1.16.0"
}

variable "prefix" {
  type = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,45}[a-z0-9]$", var.prefix))
    error_message = "Host prefix must be 2-47 lowercase letters, digits or hyphens, starting with a letter and ending with a letter or digit."
  }
}

variable "groups" {
  description = "Groups of actual machines; co-located roles share a single counted machine. Empty groups are allowed only for unconfigured contract previews."
  type = map(object({
    count         = number
    roles         = set(string)
    instance_type = string
    root_disk_gib = number
    data_disks = map(object({
      size_gib        = number
      type            = string
      encrypted       = bool
      retain_on_pause = bool
    }))
  }))
  validation {
    condition = alltrue([for name, g in var.groups :
      can(regex("^[a-z][a-z0-9-]{0,23}$", name)) &&
      g.count >= 0 && g.count == floor(g.count) && length(g.roles) > 0 &&
      can(regex("^[a-z][a-z0-9]*[.][a-z0-9]+$", g.instance_type)) &&
      g.root_disk_gib > 0 && g.root_disk_gib == floor(g.root_disk_gib) &&
      alltrue([for role in g.roles : contains([
        "control-plane", "etcd", "worker", "nginx", "nfs", "postgresql", "activemq-storage",
        "observ-control-plane", "observ-etcd", "observ-worker", "observ-nginx", "observ-nfs",
        "wireguard", "runner"
      ], role)])
    ])
    error_message = "Supply valid machine-group names, nonnegative integer counts, supported roles, instance types and positive integer root disk sizes."
  }
  validation {
    condition = alltrue(flatten([for g in values(var.groups) : [for name, disk in g.data_disks :
      can(regex("^[a-z][a-z0-9-]{0,23}$", name)) && disk.size_gib > 0 &&
      disk.size_gib == floor(disk.size_gib) && contains(["gp3", "io2"], disk.type) &&
      disk.encrypted && disk.retain_on_pause
    ]]))
    error_message = "Data disks require valid names, positive integer GiB, gp3/io2, encryption and retained data on pause."
  }
}

locals {
  machines = flatten([for name, g in var.groups : [for i in range(g.count) : {
    name          = "${var.prefix}-${name}-${i + 1}"
    group         = name
    roles         = sort(tolist(g.roles))
    instance_type = g.instance_type
    root_disk_gib = g.root_disk_gib
    data_disks    = g.data_disks
  }]])
}

output "inventory" {
  description = "Declared machine inventory; not observed AWS resources. A multi-role machine appears once."
  value = {
    vm_count = length(local.machines)
    machines = local.machines
    roles = { for role in distinct(flatten([for m in local.machines : m.roles])) :
      role => length([for m in local.machines : m if contains(m.roles, role)])
    }
  }
}

terraform {
  required_version = "= 1.16.0"
}

variable "configuration" {
  description = "Non-secret environment configuration. Profile and SIZE never select state identity."
  type = object({
    environment_id = string
    shared_base_id = string
    profile        = string
    dns_suffix     = string
    tags           = map(string)
    capabilities = optional(object({
      esignet = optional(object({ enabled = optional(bool, false) }), {})
    }), {})
    environment_vms = map(object({
      count      = number, roles = set(string), instance_type = string, root_disk_gib = number
      data_disks = map(object({ size_gib = number, type = string, encrypted = bool, retain_on_pause = bool }))
    }))
    shared_vms = map(object({
      count      = number, roles = set(string), instance_type = string, root_disk_gib = number
      data_disks = map(object({ size_gib = number, type = string, encrypted = bool, retain_on_pause = bool }))
    }))
    shared_inventory_complete = bool
    workload_settings = map(object({
      release            = string
      resources_path     = string
      startup_probe_path = string
      requests           = object({ cpu = string, memory = string })
      limits             = object({ cpu = string, memory = string })
      startup_probe = object({
        initial_delay_seconds = number
        period_seconds        = number
        timeout_seconds       = number
        failure_threshold     = number
      })
    }))
  })
  validation {
    condition = var.configuration.environment_id != "shared" && alltrue([for id in [var.configuration.environment_id, var.configuration.shared_base_id] :
      can(regex("^[a-z][a-z0-9-]{0,38}[a-z0-9]$", id))
    ])
    error_message = "Environment and shared-base IDs must satisfy the 2-40 character lowercase name contract; shared is reserved for shared-resource ownership."
  }
  validation {
    condition     = contains(keys(jsondecode(file("${path.module}/../../profiles/profiles.json")).profiles), var.configuration.profile)
    error_message = "Only profiles registered in terraform/profiles/profiles.json are defined. Hackathon deployment is gated pending its scope."
  }
  validation {
    condition = length("${var.configuration.environment_id}.${var.configuration.dns_suffix}") <= 253 && alltrue([
      for label in split(".", var.configuration.dns_suffix) : length(label) <= 63 &&
      can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", label))
    ]) && length(split(".", var.configuration.dns_suffix)) >= 2
    error_message = "Supply a valid lowercase DNS suffix; the complete environment domain must fit DNS limits."
  }
  validation {
    condition = length(setintersection(toset(keys(var.configuration.tags)), toset([
      "KitEnvironment", "KitSharedBase", "KitProfile", "ManagedBy", "created-by-sandbox-kit", "sandbox-kit-environment"
    ]))) == 0
    error_message = "Do not override Kit-owned identity/ownership tags."
  }
  validation {
    condition = alltrue([for s in values(var.configuration.workload_settings) :
      can(regex("^[a-z0-9][a-z0-9-]*$", s.release)) &&
      can(regex("^[a-zA-Z][a-zA-Z0-9_.]*$", s.resources_path)) &&
      can(regex("^[a-zA-Z][a-zA-Z0-9_.]*$", s.startup_probe_path)) &&
      alltrue([for cpu in [s.requests.cpu, s.limits.cpu] :
        can(regex("^([0-9]+([.][0-9]+)?|[1-9][0-9]*m)$", cpu)) && try(tonumber(trimsuffix(cpu, "m")) > 0, false)
      ]) &&
      alltrue([for memory in [s.requests.memory, s.limits.memory] :
        can(regex("^[1-9][0-9]*(Ki|Mi|Gi|Ti|K|M|G|T)?$", memory))
      ]) &&
      s.startup_probe.initial_delay_seconds >= 0 &&
      alltrue([for n in [s.startup_probe.initial_delay_seconds, s.startup_probe.period_seconds,
        s.startup_probe.timeout_seconds, s.startup_probe.failure_threshold] : n == floor(n)
      ]) && min(s.startup_probe.period_seconds, s.startup_probe.timeout_seconds, s.startup_probe.failure_threshold) > 0
    ])
    error_message = "Workload settings require explicit chart paths, positive CPU/memory quantities and valid integer startup-probe timing."
  }
  validation {
    condition = length(distinct([for s in values(var.configuration.workload_settings) :
      "${s.release}/${s.resources_path}"
      ])) == length(var.configuration.workload_settings) && length(distinct([
      for s in values(var.configuration.workload_settings) : "${s.release}/${s.startup_probe_path}"
    ])) == length(var.configuration.workload_settings)
    error_message = "Each release resource/probe path must have one configuration owner."
  }
}

module "environment_hosts" {
  source = "../host-contract"
  prefix = var.configuration.environment_id
  groups = var.configuration.environment_vms
}

module "shared_hosts" {
  source = "../host-contract"
  prefix = "shared-${var.configuration.shared_base_id}"
  groups = var.configuration.shared_vms
}

locals {
  state_keys = { for layer in ["machines", "platform", "mosip"] :
    layer => "environments/${var.configuration.environment_id}/${layer}/terraform.tfstate"
  }
  workload_values = { for release in distinct([for s in values(var.configuration.workload_settings) : s.release]) :
    release => merge([for s in values(var.configuration.workload_settings) : {
      "${s.resources_path}.requests.cpu"            = s.requests.cpu
      "${s.resources_path}.requests.memory"         = s.requests.memory
      "${s.resources_path}.limits.cpu"              = s.limits.cpu
      "${s.resources_path}.limits.memory"           = s.limits.memory
      "${s.startup_probe_path}.initialDelaySeconds" = tostring(s.startup_probe.initial_delay_seconds)
      "${s.startup_probe_path}.periodSeconds"       = tostring(s.startup_probe.period_seconds)
      "${s.startup_probe_path}.timeoutSeconds"      = tostring(s.startup_probe.timeout_seconds)
      "${s.startup_probe_path}.failureThreshold"    = tostring(s.startup_probe.failure_threshold)
    } if s.release == release]...)
  }
}

output "contract" {
  value = {
    environment_id = var.configuration.environment_id
    shared_base_id = var.configuration.shared_base_id
    profile        = var.configuration.profile
    domain         = "${var.configuration.environment_id}.${var.configuration.dns_suffix}"
    tags = merge(var.configuration.tags, {
      KitEnvironment          = var.configuration.environment_id
      KitSharedBase           = var.configuration.shared_base_id
      KitProfile              = var.configuration.profile
      ManagedBy               = "mosip-sandbox-kit"
      created-by-sandbox-kit  = "true"
      sandbox-kit-environment = "${var.configuration.environment_id}-sandbox-kit"
    })
    state_keys       = local.state_keys
    shared_state_key = "shared/${var.configuration.shared_base_id}/base/terraform.tfstate"
    inventory = {
      status                    = "configuration_only; no cloud resources"
      environment               = module.environment_hosts.inventory
      shared                    = module.shared_hosts.inventory
      shared_inventory_complete = var.configuration.shared_inventory_complete
      declared_standalone_total = module.environment_hosts.inventory.vm_count + module.shared_hosts.inventory.vm_count
      complete_standalone_total = var.configuration.shared_inventory_complete ? module.environment_hosts.inventory.vm_count + module.shared_hosts.inventory.vm_count : null
    }
    workload_values      = local.workload_values
    deployment_available = false
    availability_reason  = var.configuration.profile == "hackathon" ? "Jo service/journey list pending" : "Step 2 deployment exit checks pending"
    esignet_enabled      = var.configuration.capabilities.esignet.enabled
  }
}

variables {
  configuration = {
    environment_id = "test-aa"
    shared_base_id = "test-base"
    profile        = "rdi-reference"
    dns_suffix     = "example.invalid"
    tags           = {}
    environment_vms = {
      node = {
        count      = 1, roles = ["control-plane", "etcd", "worker"], instance_type = "t3a.2xlarge", root_disk_gib = 64
        data_disks = {}
      }
      support = {
        count      = 1, roles = ["nginx", "nfs", "postgresql", "activemq-storage"], instance_type = "t3a.2xlarge", root_disk_gib = 24
        data_disks = { database = { size_gib = 200, type = "gp3", encrypted = true, retain_on_pause = true } }
      }
    }
    shared_vms = {
      access = {
        count      = 1, roles = ["wireguard"], instance_type = "t3.medium", root_disk_gib = 24
        data_disks = {}
      }
    }
    shared_inventory_complete = true
    workload_settings = {
      sample = {
        release  = "test-release", resources_path = "resources", startup_probe_path = "startupProbe"
        requests = { cpu = "100m", memory = "256Mi" }
        limits   = { cpu = "1", memory = "1Gi" }
        startup_probe = {
          initial_delay_seconds = 0, period_seconds = 10, timeout_seconds = 2, failure_threshold = 30
        }
      }
    }
  }
}

run "count_physical_hosts_and_resources" {
  command = plan
  assert {
    condition     = output.contract.inventory.environment.vm_count == 2 && output.contract.inventory.complete_standalone_total == 3
    error_message = "Co-located roles must count once, and shared hosts must enter the standalone total."
  }
  assert {
    condition     = output.contract.workload_values["test-release"]["resources.requests.cpu"] == "100m" && output.contract.workload_values["test-release"]["startupProbe.failureThreshold"] == "30"
    error_message = "tfvars resource and startup-probe settings must reach the effective wrapper contract."
  }
  assert {
    condition     = output.contract.state_keys.mosip == "environments/test-aa/mosip/terraform.tfstate" && !output.contract.deployment_available && !output.contract.esignet_enabled
    error_message = "State must use environment identity, and deployment/eSignet must stay gated."
  }
}

run "profile_does_not_select_state" {
  command = plan
  variables {
    configuration = merge(var.configuration, { profile = "hackathon" })
  }
  assert {
    condition     = output.contract.state_keys == run.count_physical_hosts_and_resources.contract.state_keys && !output.contract.deployment_available
    error_message = "A profile change must retain environment state identity and keep hackathon gated."
  }
}

run "esignet_rdi_has_no_compute_or_state_effect" {
  command = plan
  variables {
    configuration = merge(var.configuration, { capabilities = { esignet = { enabled = true } } })
  }
  assert {
    condition     = output.contract.esignet_enabled && output.contract.inventory == run.count_physical_hosts_and_resources.contract.inventory && output.contract.state_keys == run.count_physical_hosts_and_resources.contract.state_keys
    error_message = "Enabling eSignet must not add hosts, resize hosts or select new state keys."
  }
}

run "esignet_hackathon_retains_scope_gate" {
  command = plan
  variables {
    configuration = merge(var.configuration, { profile = "hackathon", capabilities = { esignet = { enabled = true } } })
  }
  assert {
    condition     = output.contract.esignet_enabled && !output.contract.deployment_available && output.contract.inventory == run.count_physical_hosts_and_resources.contract.inventory
    error_message = "Hackathon supports the capability setting while its unresolved service scope stays gated."
  }
}

run "independent_environment" {
  command = plan
  variables {
    configuration = merge(var.configuration, { environment_id = "test-bb" })
  }
  assert {
    condition     = output.contract.state_keys.mosip != run.count_physical_hosts_and_resources.contract.state_keys.mosip && output.contract.shared_state_key == run.count_physical_hosts_and_resources.contract.shared_state_key && output.contract.domain != run.count_physical_hosts_and_resources.contract.domain
    error_message = "Two environments must have distinct state/domain with the same explicit shared-base identity."
  }
}

run "incomplete_shared_inventory" {
  command = plan
  variables {
    configuration = merge(var.configuration, { shared_inventory_complete = false })
  }
  assert {
    condition     = output.contract.inventory.complete_standalone_total == null
    error_message = "Incomplete shared inventory must not claim a complete deployment total."
  }
}

run "reject_environment_traversal" {
  command = plan
  variables {
    configuration = merge(var.configuration, { environment_id = "../other" })
  }
  expect_failures = [var.configuration]
}

run "reject_reserved_ownership_tags" {
  command = plan
  variables {
    configuration = merge(var.configuration, { tags = { ManagedBy = "other" } })
  }
  expect_failures = [var.configuration]
}

run "reject_invalid_resource_quantity" {
  command = plan
  variables {
    configuration = merge(var.configuration, {
      workload_settings = { sample = merge(var.configuration.workload_settings.sample, { requests = { cpu = "0", memory = "256Mi" } }) }
    })
  }
  expect_failures = [var.configuration]
}

run "compute_configuration_reaches_inventory" {
  command = plan
  variables {
    configuration = merge(var.configuration, {
      environment_vms = merge(var.configuration.environment_vms, {
        node = merge(var.configuration.environment_vms.node, { count = 2, instance_type = "m6i.2xlarge", root_disk_gib = 128 })
      })
    })
  }
  assert {
    condition     = output.contract.inventory.environment.vm_count == 3 && output.contract.inventory.environment.machines[0].instance_type == "m6i.2xlarge" && output.contract.inventory.environment.machines[0].root_disk_gib == 128
    error_message = "Configuration must control VM counts, instance type and disk settings without source edits."
  }
}

run "ownership_tags_follow_environment_and_cannot_be_overridden" {
  command = plan
  assert {
    condition     = output.contract.tags["created-by-sandbox-kit"] == "true" && output.contract.tags["sandbox-kit-environment"] == "test-aa-sandbox-kit"
    error_message = "Required discovery tags must identify the creating kit and environment."
  }
}

run "reject_ownership_marker_override" {
  command = plan
  variables {
    configuration = merge(var.configuration, { tags = { created-by-sandbox-kit = "false" } })
  }
  expect_failures = [var.configuration]
}

run "shared_marker_is_not_an_environment" {
  command = plan
  variables {
    configuration = merge(var.configuration, { environment_id = "shared" })
  }
  expect_failures = [var.configuration]
}

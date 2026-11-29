# D4: the configuration generated for a declared hackathon environment
# (scripts/implementation/kit_machines.py --environment hackathon-small) satisfies the contract.
variables {
  configuration = jsondecode(file("test-fixtures/hackathon-small.json")).configuration
}

run "generated_hackathon_configuration" {
  command = plan
  assert {
    condition     = output.contract.domain == "hackathon-small.sandbox.fixture.invalid" && output.contract.profile == "hackathon" && output.contract.tags.KitProfile == "hackathon"
    error_message = "The generated configuration keeps its declared identity and derived domain."
  }
  assert {
    condition     = output.contract.inventory.environment.vm_count == 2 && output.contract.inventory.complete_standalone_total == 3
    error_message = "Option A: one node and one support host, beside the one shared WireGuard host."
  }
  assert {
    condition     = output.contract.state_keys.machines == "environments/hackathon-small/machines/terraform.tfstate"
    error_message = "State identity comes from the environment id, never the profile or size."
  }
  assert {
    condition     = !output.contract.esignet_enabled && !output.contract.deployment_available
    error_message = "eSignet is opt-in and off as declared; deployment stays gated."
  }
}

run "esignet_opted_in" {
  command = plan
  variables {
    configuration = merge(jsondecode(file("test-fixtures/hackathon-small.json")).configuration, { capabilities = { esignet = { enabled = true } } })
  }
  assert {
    condition     = output.contract.esignet_enabled && !output.contract.deployment_available
    error_message = "Opting in selects eSignet; deployment stays gated."
  }
}

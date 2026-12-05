run "default_is_private" {
  command = plan
  variables { config_path = "test-fixtures/minimal.json" }
  assert {
    condition     = length(output.environments["fork-ref"].public_applications) == 0
    error_message = "An omitted public-access selection must be empty."
  }
}

run "selection_comes_from_the_single_configuration" {
  command = plan
  variables { config_path = "test-fixtures/public-access.json" }
  assert {
    condition     = toset(output.environments["fork-ref"].public_applications) == toset(["register-id"])
    error_message = "The selected application must come from the environment configuration."
  }
}

mock_provider "helm" {}

variables {
  environment_id    = "sandboxkit"
  domain            = "sandboxkit.sandbox.fixture.invalid"
  public_hosts      = ["api.sandboxkit.sandbox.fixture.invalid", "admin.sandboxkit.sandbox.fixture.invalid", "prereg.sandboxkit.sandbox.fixture.invalid", "pmp.sandboxkit.sandbox.fixture.invalid"]
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
}

run "pinned_gateway_plan" {
  command = plan
  assert {
    condition     = output.handoff.public_host == "api.sandboxkit.sandbox.fixture.invalid" && toset(output.handoff.public_hosts) == toset(["api.sandboxkit.sandbox.fixture.invalid", "admin.sandboxkit.sandbox.fixture.invalid", "prereg.sandboxkit.sandbox.fixture.invalid", "pmp.sandboxkit.sandbox.fixture.invalid"]) && output.handoff.internal_host == "api-internal.sandboxkit.sandbox.fixture.invalid"
    error_message = "Public UI hosts and the internal host must follow the reviewed domain."
  }
}

run "shared_identity_denied" {
  command = plan
  variables { environment_id = "shared" }
  expect_failures = [var.environment_id]
}

run "invalid_domain_denied" {
  command = plan
  variables { domain = "sandboxkit/other" }
  expect_failures = [var.domain]
}

# D6: the storage domain must be one declared in sandbox-kit.config.json.
mock_provider "helm" {}
mock_provider "kubernetes" {}

variables {
  chart_path        = "../../../private/upstream-artifacts/b629c5fa9543223339952d9f7c478189c2e8f8695846f513b8d2a45ded7a5ac9.tgz"
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
  server            = "10.0.3.10"
  domain            = "hackathon-small.sandbox.fixture.invalid"
  include_activemq  = false
}

run "declared_profile_environment_without_activemq" {
  command = plan
  assert {
    condition     = keys(kubernetes_storage_class_v1.nfs) == ["nfs-csi"] && kubernetes_storage_class_v1.nfs["nfs-csi"].parameters.share == "/srv/nfs/mosip/${var.domain}"
    error_message = "A declared selection-profile environment gets only the general export under its own domain."
  }
}

run "undeclared_domain_denied" {
  command = plan
  variables { domain = "nowhere.sandbox.fixture.invalid" }
  expect_failures = [var.domain]
}

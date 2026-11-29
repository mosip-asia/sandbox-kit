mock_provider "kubernetes" {}
variables {
  environment_id = "sandboxkit"
  input_path     = "../../../private/2.8-platform-prerequisites/external-bootstrap-fixture.json"
  input_sha256   = filesha256("../../../private/2.8-platform-prerequisites/external-bootstrap-fixture.json")
}
run "owned_external_bootstrap_plan" {
  command = plan
  assert {
    condition     = kubernetes_namespace_v1.external["softhsm"].metadata[0].labels["istio-injection"] == "enabled" && length(kubernetes_config_map_v1.external) == 3 && length(kubernetes_secret_v1.external) == 3
    error_message = "The upstream label and six explicit bootstrap owners must be retained."
  }
}
run "changed_input_denied" {
  command = plan
  variables { input_sha256 = "0000000000000000000000000000000000000000000000000000000000000000" }
  expect_failures = [kubernetes_namespace_v1.external]
}
run "shared_owner_denied" {
  command = plan
  variables { environment_id = "shared" }
  expect_failures = [var.environment_id]
}

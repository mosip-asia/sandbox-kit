# D6: the environment must be declared, and the landing-page domain must be that environment's.
mock_provider "kubernetes" {}
variables {
  input_path   = "../../../private/2.8-platform-prerequisites/external-bootstrap-fixture.json"
  input_sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-bootstrap-fixture.json")
}
run "reference_fixture_refused_for_another_environment" {
  command = plan
  variables { environment_id = "hackathon-small" }
  expect_failures = [kubernetes_namespace_v1.external]
}
run "undeclared_environment_denied" {
  command = plan
  variables { environment_id = "nowhere" }
  expect_failures = [var.environment_id]
}

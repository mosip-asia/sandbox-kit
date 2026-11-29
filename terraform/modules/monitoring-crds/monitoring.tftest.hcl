mock_provider "helm" {}
mock_provider "kubernetes" {}

variables {
  environment_id    = "sandboxkit"
  chart_path        = "../../../private/upstream-artifacts/bb72c158797329d61cf13c09e5cb5735c057fbfa9838c931ffa5115f7ee5697b.tgz"
  values_path       = "fixtures/values.json"
  values_sha256     = filesha256("fixtures/values.json")
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
}

run "locked_inputs_plan" { command = plan }

run "changed_chart_denied" {
  command = plan
  variables { chart_path = "../../../terraform/os-package-lock.json" }
  expect_failures = [helm_release.rancher_monitoring_crd]
}

run "changed_values_denied" {
  command = plan
  variables { values_sha256 = "0000000000000000000000000000000000000000000000000000000000000000" }
  expect_failures = [helm_release.rancher_monitoring_crd]
}

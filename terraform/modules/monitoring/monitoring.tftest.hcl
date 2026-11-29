mock_provider "helm" {}

variables {
  environment_id    = "sandboxkit"
  namespace         = "cattle-monitoring-system"
  chart_path        = "../../../private/upstream-artifacts/6fbe9debce14729bbbdbdb0cc60f4c8bfa67708482610c10c8711d1b6acc2f01.tgz"
  values_path       = "fixtures/values.json"
  values_sha256     = filesha256("fixtures/values.json")
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
}

run "locked_inputs_plan" { command = plan }

run "changed_chart_denied" {
  command = plan
  variables { chart_path = "../../../terraform/os-package-lock.json" }
  expect_failures = [helm_release.rancher_monitoring]
}

run "changed_values_denied" {
  command = plan
  variables { values_sha256 = "0000000000000000000000000000000000000000000000000000000000000000" }
  expect_failures = [helm_release.rancher_monitoring]
}

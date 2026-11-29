mock_provider "helm" {}
mock_provider "kubernetes" {}

variables {
  environment_id    = "sandboxkit"
  chart_path        = "../../../private/upstream-artifacts/6392806a0c19acd7ffeb63e0721273461475e39fc94ddb5bea23796724d1af49.tgz"
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
}

run "locked_operator_plan" {
  command = plan
  assert {
    condition     = output.handoff.watched_namespace == "istio-system" && helm_release.istio_operator.skip_crds
    error_message = "The operator must watch the selected mesh and own its templated CRD."
  }
}

run "changed_chart_denied" {
  command = plan
  variables { chart_path = "../../../terraform/os-package-lock.json" }
  expect_failures = [helm_release.istio_operator]
}

run "shared_identity_denied" {
  command = plan
  variables { environment_id = "shared" }
  expect_failures = [var.environment_id]
}

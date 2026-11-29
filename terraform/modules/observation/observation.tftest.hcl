mock_provider "helm" {}
mock_provider "kubernetes" {}
variables {
  environment_id    = "sandboxkit"
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
  chart_paths = {
    "ingress-nginx" = "../../../private/upstream-artifacts/74f6590786bee20295bbe76f914514d9a111d7e9317acf13d26de482ae8abc1a.tgz"
    "rancher"       = "../../../private/upstream-artifacts/88f800c1174ba34c0027e6eab365a546ef409c8361670d244e8553a024fd23a2.tgz"
    "keycloak"      = "../../../private/upstream-artifacts/91371a789b6b42c7b9d550ee7f45cef2460ac8cedbb9e22725e83033e8ba65bc.tgz"
  }
  inputs = {
    "ingress-nginx" = { path = "fixtures/ingress-nginx-synthetic.json", sha256 = filesha256("fixtures/ingress-nginx-synthetic.json") }
    "rancher"       = { path = "fixtures/rancher-synthetic.json", sha256 = filesha256("fixtures/rancher-synthetic.json") }
    "keycloak"      = { path = "fixtures/keycloak-synthetic.json", sha256 = filesha256("fixtures/keycloak-synthetic.json") }
  }
}
run "ordered_obs_plan" {
  command = plan
  assert {
    condition     = output.handoff.auth_host != "iam.sandboxkit.sandbox.fixture.invalid" && !output.handoff.runtime_accepted
    error_message = "OBS IAM must remain isolated and source checks cannot claim runtime acceptance."
  }
}
run "changed_rancher_input_denied" {
  command = plan
  variables {
    inputs = merge(var.inputs, { rancher = { path = var.inputs["rancher"].path, sha256 = "0000000000000000000000000000000000000000000000000000000000000000" } })
  }
  expect_failures = [helm_release.rancher]
}
run "shared_owner_denied" {
  command = plan
  variables { environment_id = "shared" }
  expect_failures = [var.environment_id]
}

run "main_iam_collision_denied" {
  command = plan
  variables {
    inputs = merge(var.inputs, { keycloak = { path = "fixtures/main-iam-collision.json", sha256 = filesha256("fixtures/main-iam-collision.json") } })
  }
  expect_failures = [helm_release.keycloak]
}

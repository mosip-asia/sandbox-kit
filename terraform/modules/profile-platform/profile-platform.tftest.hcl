# Offline plan with mock providers for a hackathon environment's platform (D3 Option A, D5).
# Inputs are compiled offline by scripts/implementation/profile_platform_inputs.py --offline-fixture.
mock_provider "helm" {}
mock_provider "kubernetes" {}

variables {
  environment_id    = "hackathon-small"
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
  storage = {
    chart_path = "../../../private/upstream-artifacts/b629c5fa9543223339952d9f7c478189c2e8f8695846f513b8d2a45ded7a5ac9.tgz"
    server     = "10.0.3.20"
  }
  chart_paths = {
    "istio-operator"         = "../../../private/upstream-artifacts/6392806a0c19acd7ffeb63e0721273461475e39fc94ddb5bea23796724d1af49.tgz"
    "rancher-monitoring-crd" = "../../../private/upstream-artifacts/bb72c158797329d61cf13c09e5cb5735c057fbfa9838c931ffa5115f7ee5697b.tgz"
  }
  inputs = { for name in ["global", "mesh", "rancher-monitoring-crd"] : name => {
    path = "test-fixtures/${name}.json", sha256 = filesha256("test-fixtures/${name}.json")
  } }
}

run "single_cluster_platform_without_observation" {
  command = plan
  assert {
    condition     = output.handoff.domain == "hackathon-small.sandbox.fixture.invalid" && kubernetes_config_map_v1.global.data["installation-domain"] == output.handoff.domain
    error_message = "The platform takes its domain from sandbox-kit.config.json."
  }
  assert {
    condition     = toset(module.gateways.handoff.public_hosts) == toset(["api.hackathon-small.sandbox.fixture.invalid", "prereg.hackathon-small.sandbox.fixture.invalid", "pmp.hackathon-small.sandbox.fixture.invalid", "admin.hackathon-small.sandbox.fixture.invalid"])
    error_message = "The reviewed platform global configuration exposes every MOSIP public host through the Istio public Gateway."
  }
  assert {
    condition     = length(module.storage.handoff.storage_classes) == 1
    error_message = "One general NFS class; no ActiveMQ export."
  }
  assert {
    condition     = jsondecode(file(var.inputs["mesh"].path)).resources[0].spec.values.global.proxy.resources.requests == { cpu = "10m", memory = "64Mi" }
    error_message = "The small size sets measured sidecar requests in the IstioOperator."
  }
  assert {
    condition     = jsondecode(file(var.inputs["mesh"].path)).resources[0].spec.components.pilot.k8s.resources.requests == { cpu = "100m", memory = "512Mi" }
    error_message = "The small size sets measured istiod requests."
  }
}

run "changed_input_denied" {
  command = plan
  variables {
    inputs = merge({ for name in ["mesh", "rancher-monitoring-crd"] : name => {
      path = "test-fixtures/${name}.json", sha256 = filesha256("test-fixtures/${name}.json")
    } }, { global = { path = "test-fixtures/global.json", sha256 = "0000000000000000000000000000000000000000000000000000000000000000" } })
  }
  expect_failures = [kubernetes_config_map_v1.global]
}

run "reference_environment_denied" {
  command = plan
  variables { environment_id = "sandboxkit" }
  expect_failures = [var.environment_id]
}

run "undeclared_environment_denied" {
  command = plan
  variables { environment_id = "nowhere" }
  expect_failures = [var.environment_id]
}

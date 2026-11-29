# Offline plan with mock providers for a hackathon environment's external services (D3 Option A).
# Inputs are compiled offline by scripts/implementation/profile_external_inputs.py --offline-fixture
# (placeholder credentials only).
mock_provider "helm" {}
mock_provider "kubernetes" {}

variables {
  environment_id    = "hackathon-small"
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
  chart_paths = { for pair in flatten([for chart in jsondecode(file("../../../upstream-lock.json")).charts : [
    for use in chart.uses : { release = use.release, path = "../../../private/upstream-artifacts/${chart.cache_filename}" } if use.layer == "external"
  ]]) : pair.release => pair.path }
  inputs = { for name in ["bootstrap", "stubs", "postgres-credential", "postgres-init", "keycloak", "keycloak-init", "softhsm-kernel", "softhsm-ida", "minio", "kafka", "istio-addons-psql", "istio-addons-iam", "istio-addons-minio"] : name => {
    path = "test-fixtures/${name}.json", sha256 = filesha256("test-fixtures/${name}.json")
  } }
}

run "selected_external_services_on_the_reference_owners" {
  command = plan
  assert {
    condition     = output.handoff.external_releases == 10 && toset(keys(kubernetes_namespace_v1.external)) == toset(["activemq", "kafka", "keycloak", "minio", "postgres"])
    error_message = "Ten selected releases; no ClamAV namespace, and activemq holds only stubs."
  }
  assert {
    condition     = toset(output.handoff.stubs) == toset(["ConfigMap/activemq/activemq-activemq-artemis-share", "Secret/activemq/activemq-activemq-artemis"])
    error_message = "The ActiveMQ stubs config-server reads are created by this module."
  }
  assert {
    condition     = length(module.bootstrap.namespace_names) == 5
    error_message = "The reused reference bootstrap keeps its own namespaces and six objects."
  }
}

run "reference_environment_denied" {
  command = plan
  variables { environment_id = "sandboxkit" }
  expect_failures = [var.environment_id]
}

run "changed_stub_denied" {
  command = plan
  variables {
    inputs = merge({ for name in ["bootstrap", "postgres-credential", "postgres-init", "keycloak", "keycloak-init", "softhsm-kernel", "softhsm-ida", "minio", "kafka", "istio-addons-psql", "istio-addons-iam", "istio-addons-minio"] : name => {
      path = "test-fixtures/${name}.json", sha256 = filesha256("test-fixtures/${name}.json")
    } }, { stubs = { path = "test-fixtures/stubs.json", sha256 = "0000000000000000000000000000000000000000000000000000000000000000" } })
  }
  expect_failures = [kubernetes_namespace_v1.external]
}

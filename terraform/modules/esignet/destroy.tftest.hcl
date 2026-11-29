# Mocked Kubernetes resources only; this is not a live teardown.
mock_provider "helm" {}
mock_provider "kubernetes" {
  mock_data "kubernetes_secret_v1" {
    defaults = { type = "Opaque" }
  }
}

variables {
  environment_id = "fixture"
  domain         = "example.invalid"
  enabled        = false
  stage          = "storage"
  artifacts = {
    chart_paths       = {}
    inputs            = {}
    retained          = { path = "tests/fixtures/retained.json", sha256 = filesha256("tests/fixtures/retained.json") }
    lock_path         = "tests/fixtures/lock.json"
    postrenderer_path = "unused"
    storage_class     = "fixture"
  }
}

# Terraform test destroys this mocked state during cleanup. A prevent_destroy
# guard on any of these resources makes that cleanup fail.
run "create_and_cleanup_retained_resources" {
  command = apply
  assert {
    condition = (kubernetes_namespace_v1.retained.metadata[0].name == "esignet" &&
      kubernetes_persistent_volume_claim_v1.signing.metadata[0].name == "kit-esignet-signing" &&
      kubernetes_secret_v1.credentials.metadata[0].name == "kit-esignet-credentials" &&
      kubernetes_secret_v1.signing_pin.metadata[0].name == "softhsm-esignet" &&
      kubernetes_secret_v1.application.metadata[0].name == "kit-esignet-application" &&
    kubernetes_secret_v1.misp.metadata[0].name == "esignet-misp-onboarder-key")
    error_message = "All retained eSignet resources must exist in the mocked state before cleanup."
  }
}

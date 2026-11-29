# Preserve the pinned Infra prerequisites order with explicit Terraform owners.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm       = { source = "hashicorp/helm", version = "= 2.17.0" }
    kubernetes = { source = "hashicorp/kubernetes", version = "= 2.36.0" }
  }
}
variable "environment_id" { type = string }
variable "domain" { type = string }
variable "chart_paths" { type = map(string) }
variable "inputs" { type = map(object({ path = string, sha256 = string })) }
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }

resource "kubernetes_config_map_v1" "global" {
  metadata {
    name      = "global"
    namespace = "default"
    labels = {
      created-by-sandbox-kit  = "true"
      sandbox-kit-environment = "${var.environment_id}-sandbox-kit"
    }
  }
  data = jsondecode(file(var.inputs["global"].path))
  lifecycle {
    precondition {
      condition     = filesha256(var.inputs["global"].path) == var.inputs["global"].sha256
      error_message = "Global configuration changed after review."
    }
    precondition {
      condition     = jsondecode(file(var.inputs["global"].path))["installation-domain"] == var.domain
      error_message = "Global configuration belongs to another domain."
    }
  }
}

resource "kubernetes_namespace_v1" "mesh" {
  for_each = toset(["istio-system", "httpbin"])
  metadata {
    name = each.key
    labels = merge({
      created-by-sandbox-kit  = "true"
      sandbox-kit-environment = "${var.environment_id}-sandbox-kit"
    }, each.key == "httpbin" ? { istio-injection = "enabled" } : {})
  }
}

module "monitoring_crds" {
  source            = "../monitoring-crds"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["rancher-monitoring-crd"]
  values_path       = var.inputs["rancher-monitoring-crd"].path
  values_sha256     = var.inputs["rancher-monitoring-crd"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
}
module "operator" {
  source            = "../istio-operator"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["istio-operator"]
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.monitoring_crds]
}
module "mesh" {
  source            = "../prerequisite-manifests"
  release           = "istio-mesh"
  environment_id    = var.environment_id
  input_path        = var.inputs["mesh"].path
  input_sha256      = var.inputs["mesh"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.operator, kubernetes_config_map_v1.global, kubernetes_namespace_v1.mesh]
}
module "gateways" {
  source            = "../istio-gateway"
  environment_id    = var.environment_id
  domain            = var.domain
  public_hosts      = ["api.${var.domain}"]
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.mesh]
}
module "httpbin" {
  source            = "../prerequisite-manifests"
  release           = "httpbin"
  environment_id    = var.environment_id
  input_path        = var.inputs["httpbin"].path
  input_sha256      = var.inputs["httpbin"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.gateways]
}
module "monitoring" {
  source            = "../monitoring"
  environment_id    = var.environment_id
  namespace         = module.monitoring_crds.handoff.namespace
  chart_path        = var.chart_paths["rancher-monitoring"]
  values_path       = var.inputs["rancher-monitoring"].path
  values_sha256     = var.inputs["rancher-monitoring"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.httpbin]
}
module "logging" {
  source            = "../platform-logging"
  environment_id    = var.environment_id
  chart_paths       = var.chart_paths
  inputs            = var.inputs
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.monitoring]
}
module "logging_init" {
  source            = "../prerequisite-manifests"
  release           = "logging-init"
  environment_id    = var.environment_id
  input_path        = var.inputs["logging-init"].path
  input_sha256      = var.inputs["logging-init"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.logging]
}

output "handoff" {
  value = { last_release = module.logging_init.handoff.release, alerting = "skipped: upstream Slack parameters absent" }
}

# Platform for a selection-profile environment on one Main cluster (D3 Option A, D5).
# Reuses the reference leaf modules in the reference order: NFS storage from the
# environment's support host, the global ConfigMap, the monitoring CRDs (sixteen
# selected charts render ServiceMonitor objects), the Istio operator, the mesh and
# the HTTP gateway behind the support-host NGINX. Not installed (D5): an OBS
# cluster, Rancher, the monitoring stack, logging and httpbin. ActiveMQ is stubbed,
# so its NFS class is not created.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm       = { source = "hashicorp/helm", version = "= 2.17.0" }
    kubernetes = { source = "hashicorp/kubernetes", version = "= 2.36.0" }
  }
}

# Declared environments from sandbox-kit.config.json (D6); data only.
module "kit" {
  source = "../kit-environments"
}

variable "environment_id" {
  type = string
  validation {
    condition     = try(module.kit.environments[var.environment_id].profile != "rdi-reference", false)
    error_message = "Use a selection-profile environment declared in sandbox-kit.config.json; rdi-reference keeps the reference platform."
  }
}
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }
variable "storage" {
  type        = object({ chart_path = string, server = string })
  description = "The locked NFS CSI chart and the private address of this environment's support host."
}
variable "chart_paths" {
  type = map(string)
  validation {
    condition     = toset(keys(var.chart_paths)) == toset(["istio-operator", "rancher-monitoring-crd"])
    error_message = "The profile platform installs only the Istio operator and monitoring CRD charts."
  }
}
variable "inputs" {
  type        = map(object({ path = string, sha256 = string }))
  description = "Compiled by scripts/implementation/profile_platform_inputs.py: global, mesh and rancher-monitoring-crd."
  validation {
    condition     = toset(keys(var.inputs)) == toset(["global", "mesh", "rancher-monitoring-crd"])
    error_message = "Supply exactly the global, mesh and rancher-monitoring-crd inputs."
  }
}

locals {
  domain            = module.kit.environments[var.environment_id].domain
  global_values     = jsondecode(file(var.inputs["global"].path))
  main_public_hosts = [for key in ["mosip-api-host", "mosip-prereg-host", "mosip-pmp-host", "mosip-admin-host"] : local.global_values[key]]
  labels            = { created-by-sandbox-kit = "true", sandbox-kit-environment = "${var.environment_id}-sandbox-kit" }
}

module "storage" {
  source            = "../foundation-storage"
  environment_id    = var.environment_id
  chart_path        = var.storage.chart_path
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  server            = var.storage.server
  domain            = local.domain
  include_activemq  = false
}

resource "kubernetes_config_map_v1" "global" {
  metadata {
    name      = "global"
    namespace = "default"
    labels    = local.labels
  }
  data = jsondecode(file(var.inputs["global"].path))
  lifecycle {
    precondition {
      condition     = filesha256(var.inputs["global"].path) == var.inputs["global"].sha256
      error_message = "Global configuration changed after review."
    }
    precondition {
      condition     = jsondecode(file(var.inputs["global"].path))["installation-domain"] == local.domain
      error_message = "Global configuration belongs to another domain."
    }
  }
}

resource "kubernetes_namespace_v1" "mesh" {
  metadata {
    name   = "istio-system"
    labels = local.labels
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
  depends_on        = [module.storage]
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
  domain            = local.domain
  public_hosts      = local.main_public_hosts
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.mesh]
}

output "handoff" {
  value = {
    environment      = var.environment_id
    domain           = local.domain
    storage_classes  = module.storage.handoff.storage_classes
    omitted          = ["observation cluster", "rancher", "rancher-monitoring", "logging", "httpbin", "activemq storage"]
    runtime_accepted = false
  }
}

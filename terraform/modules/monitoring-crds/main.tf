# Adapted from Allen's monitoring module at 44d1186362f1b1a2c2c2ca0774307d3ff6db438a.
# Split before the monitoring release to preserve Infra's CRDs -> Istio -> monitoring order.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm       = { source = "hashicorp/helm", version = "= 2.17.0" }
    kubernetes = { source = "hashicorp/kubernetes", version = "= 2.36.0" }
  }
}

variable "environment_id" {
  type = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,38}[a-z0-9]$", var.environment_id)) && var.environment_id != "shared"
    error_message = "Supply a valid, non-shared environment identity."
  }
}
variable "chart_path" { type = string }
variable "values_path" { type = string }
variable "values_sha256" { type = string }
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }

resource "kubernetes_namespace_v1" "monitoring" {
  metadata {
    name = "cattle-monitoring-system"
    labels = {
      created-by-sandbox-kit  = "true"
      sandbox-kit-environment = "${var.environment_id}-sandbox-kit"
    }
  }
}

resource "helm_release" "rancher_monitoring_crd" {
  name             = "rancher-monitoring-crd"
  chart            = var.chart_path
  namespace        = kubernetes_namespace_v1.monitoring.metadata[0].name
  version          = "103.1.1+up45.31.1"
  create_namespace = false
  atomic           = true
  wait             = true
  wait_for_jobs    = true
  timeout          = 900
  values           = [sensitive(jsonencode(jsondecode(file(var.values_path)).values))]
  dynamic "set" {
    for_each = jsondecode(file(var.values_path)).sets
    content {
      name  = set.key
      value = tostring(set.value)
    }
  }
  postrender {
    binary_path = "/usr/bin/python3"
    args        = [var.postrenderer_path, "--lock", var.lock_path, "--environment", var.environment_id]
  }
  lifecycle {
    precondition {
      condition     = filesha256(var.chart_path) == "bb72c158797329d61cf13c09e5cb5735c057fbfa9838c931ffa5115f7ee5697b"
      error_message = "Use the locked reference monitoring CRD package."
    }
    precondition {
      condition     = filesha256(var.values_path) == var.values_sha256
      error_message = "Monitoring CRD values differ from the reviewed environment bundle."
    }
  }
}

output "handoff" {
  value = {
    namespace = kubernetes_namespace_v1.monitoring.metadata[0].name
    release   = helm_release.rancher_monitoring_crd.name
    version   = helm_release.rancher_monitoring_crd.version
  }
}

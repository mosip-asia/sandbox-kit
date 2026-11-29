# Adapted from Allen's monitoring module at 44d1186362f1b1a2c2c2ca0774307d3ff6db438a.
# The platform root must order this after the CRD release and Infra-derived Istio bootstrap.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm = { source = "hashicorp/helm", version = "= 2.17.0" }
  }
}

variable "environment_id" {
  type = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,38}[a-z0-9]$", var.environment_id)) && var.environment_id != "shared"
    error_message = "Supply a valid, non-shared environment identity."
  }
}
variable "namespace" {
  type = string
  validation {
    condition     = var.namespace == "cattle-monitoring-system"
    error_message = "Use the namespace handed off by the monitoring CRD owner."
  }
}
variable "chart_path" { type = string }
variable "values_path" { type = string }
variable "values_sha256" { type = string }
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }

resource "helm_release" "rancher_monitoring" {
  name             = "rancher-monitoring"
  chart            = var.chart_path
  namespace        = var.namespace
  version          = "103.1.0+up45.31.1"
  create_namespace = false
  atomic           = true
  wait             = true
  wait_for_jobs    = true
  timeout          = 600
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
      condition     = filesha256(var.chart_path) == "6fbe9debce14729bbbdbdb0cc60f4c8bfa67708482610c10c8711d1b6acc2f01"
      error_message = "Use the locked reference monitoring package."
    }
    precondition {
      condition     = filesha256(var.values_path) == var.values_sha256
      error_message = "Monitoring values differ from the reviewed environment bundle."
    }
  }
}

output "handoff" {
  value = {
    namespace = helm_release.rancher_monitoring.namespace
    release   = helm_release.rancher_monitoring.name
    version   = helm_release.rancher_monitoring.version
  }
}

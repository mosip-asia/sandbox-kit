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
variable "release" {
  type = string
  validation {
    condition     = contains(["istio-mesh", "httpbin", "logging-init"], var.release)
    error_message = "Only the implemented prerequisite releases are available."
  }
}
variable "input_path" { type = string }
variable "input_sha256" { type = string }
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }

locals {
  namespace = { istio-mesh = "istio-system", httpbin = "httpbin", logging-init = "cattle-logging-system" }[var.release]
}

resource "helm_release" "manifests" {
  name             = "kit-${var.release}"
  chart            = "${path.module}/chart"
  version          = "0.1.0"
  namespace        = local.namespace
  create_namespace = false
  atomic           = true
  wait             = true
  wait_for_jobs    = true
  timeout          = 1900
  values           = [sensitive(file(var.input_path))]
  postrender {
    binary_path = "/usr/bin/python3"
    args        = [var.postrenderer_path, "--lock", var.lock_path, "--environment", var.environment_id]
  }
  lifecycle {
    precondition {
      condition     = filesha256(var.input_path) == var.input_sha256
      error_message = "Compiled prerequisite manifests changed after review."
    }
    precondition {
      condition     = alltrue([for resource in jsondecode(file(var.input_path)).resources : resource.metadata.namespace == local.namespace])
      error_message = "Prerequisite resources must stay in their declared namespace."
    }
  }
}

output "handoff" {
  value = { release = helm_release.manifests.name, namespace = local.namespace }
}

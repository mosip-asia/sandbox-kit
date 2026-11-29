# One pinned MOSIP application release; bootstrap and namespace owners are separate.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm = { source = "hashicorp/helm", version = "= 2.17.0" }
  }
}
variable "release" { type = string }
variable "layer" {
  type    = string
  default = "mosip"
  validation {
    condition     = contains(["mosip", "esignet"], var.layer)
    error_message = "Only MOSIP or optional eSignet application releases are supported."
  }
}
variable "namespace" { type = string }
variable "environment_id" { type = string }
variable "chart_path" { type = string }
variable "input_path" { type = string }
variable "input_sha256" { type = string }
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }
variable "extra_values" {
  type      = any
  default   = {}
  sensitive = true
}
locals {
  charts   = [for chart in jsondecode(file(var.lock_path)).charts : chart if anytrue([for use in chart.uses : use.layer == var.layer && use.release == var.release])]
  chart    = one(local.charts)
  compiled = jsondecode(file(var.input_path))
}
# Declared environments from sandbox-kit.config.json (D6); data only.
module "kit" {
  source = "../kit-environments"
}
resource "helm_release" "application" {
  name             = var.release
  chart            = var.chart_path
  version          = local.chart.version
  namespace        = var.namespace
  create_namespace = false
  atomic           = true
  wait             = true
  wait_for_jobs    = true
  timeout          = 1200
  values           = [sensitive(jsonencode(local.compiled.values)), sensitive(jsonencode(var.extra_values))]
  dynamic "set_sensitive" {
    for_each = local.compiled.sets
    content {
      name  = set_sensitive.key
      value = tostring(set_sensitive.value)
    }
  }
  postrender {
    binary_path = "/usr/bin/python3"
    args        = concat([var.postrenderer_path, "--lock", var.lock_path, "--environment", var.environment_id, "--locked-bootstrap"], var.layer == "esignet" ? ["--esignet-namespace", "esignet"] : [], contains(["regproc-group1", "regproc-group2", "regproc-group3", "regproc-group4", "regproc-group5", "regproc-group6", "regproc-group7"], var.release) ? ["--regproc-router-scope", filesha256("${dirname(var.postrenderer_path)}/regproc-router-scope/router-scope.jar")] : [])
  }
  lifecycle {
    precondition {
      condition     = (var.layer == "mosip" ? contains(keys(module.kit.environments), var.environment_id) : can(regex("^[a-z][a-z0-9-]{1,39}$", var.environment_id))) && length(local.charts) == 1 && filesha256(var.chart_path) == local.chart.sha256
      error_message = "Use one exact locked MOSIP package for the reviewed environment."
    }
    precondition {
      condition     = filesha256(var.input_path) == var.input_sha256
      error_message = "MOSIP compiled input changed after review."
    }
  }
}

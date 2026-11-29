# Allen's istio_addons release owner, using the pinned Infra gateway chart.
# This module does not install the operator, istiod, ingress Deployments or httpbin.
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
variable "domain" {
  type = string
  validation {
    condition     = length(var.domain) <= 253 && length(split(".", var.domain)) >= 2 && alltrue([for label in split(".", var.domain) : can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", label))])
    error_message = "Supply the reviewed environment DNS domain."
  }
}
variable "public_hosts" {
  type = list(string)
  validation {
    condition = length(var.public_hosts) > 0 && length(distinct(var.public_hosts)) == length(var.public_hosts) && alltrue([
      for host in var.public_hosts : can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?\\.${replace(var.domain, ".", "\\.")}$", host))
    ])
    error_message = "Supply distinct reviewed public hosts under the environment domain."
  }
}
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }

locals {
  chart_hashes = jsondecode(file("${path.module}/chart-sha256.json"))
}

resource "helm_release" "istio_addons" {
  name             = "istio-addons"
  chart            = "${path.module}/chart"
  namespace        = "istio-system"
  version          = "0.1.0"
  create_namespace = false
  atomic           = true
  wait             = true
  timeout          = 600
  values = [yamlencode({
    gateway = {
      public   = { enabled = true, hosts = var.public_hosts }
      internal = { enabled = true, host = "api-internal.${var.domain}" }
    }
    proxyProtocol = { enabled = false }
  })]
  postrender {
    binary_path = "/usr/bin/python3"
    args        = [var.postrenderer_path, "--lock", var.lock_path, "--environment", var.environment_id]
  }
  lifecycle {
    precondition {
      condition     = fileset("${path.module}/chart", "**") == toset(keys(local.chart_hashes)) && alltrue([for relative_path, digest in local.chart_hashes : filesha256("${path.module}/chart/${relative_path}") == digest])
      error_message = "Gateway chart differs from the pinned Infra source."
    }
  }
}

output "handoff" {
  value = {
    namespace     = helm_release.istio_addons.namespace
    release       = helm_release.istio_addons.name
    public_host   = "api.${var.domain}"
    public_hosts  = var.public_hosts
    internal_host = "api-internal.${var.domain}"
  }
}

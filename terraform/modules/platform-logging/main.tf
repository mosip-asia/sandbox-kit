# Pinned Infra prerequisite logging releases, in their declared priority order.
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
variable "chart_paths" { type = map(string) }
variable "inputs" { type = map(object({ path = string, sha256 = string })) }
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }
resource "kubernetes_namespace_v1" "logging" {
  metadata {
    name = "cattle-logging-system"
    labels = {
      created-by-sandbox-kit  = "true"
      sandbox-kit-environment = "${var.environment_id}-sandbox-kit"
    }
  }
}

resource "helm_release" "elasticsearch" {
  name             = "elasticsearch"
  chart            = var.chart_paths["elasticsearch"]
  version          = "17.9.25"
  namespace        = kubernetes_namespace_v1.logging.metadata[0].name
  create_namespace = false
  atomic           = true
  wait             = true
  wait_for_jobs    = true
  timeout          = 1200
  values           = [sensitive(jsonencode(jsondecode(file(var.inputs["elasticsearch"].path)).values))]
  dynamic "set" {
    for_each = jsondecode(file(var.inputs["elasticsearch"].path)).sets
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
      condition     = filesha256(var.chart_paths["elasticsearch"]) == "b416c6e0deb1c465d80da73f092b47bbade8e6f7088c5e51b904ef750acbddea"
      error_message = "Logging chart package differs from the locked reference."
    }
    precondition {
      condition     = filesha256(var.inputs["elasticsearch"].path) == var.inputs["elasticsearch"].sha256
      error_message = "Compiled logging inputs changed after review."
    }
  }
}

resource "helm_release" "istio_addons_logging" {
  name             = "istio-addons-logging"
  chart            = var.chart_paths["istio-addons-logging"]
  version          = "0.1.0"
  namespace        = kubernetes_namespace_v1.logging.metadata[0].name
  create_namespace = false
  atomic           = true
  wait             = true
  wait_for_jobs    = true
  timeout          = 1200
  values           = [sensitive(jsonencode(jsondecode(file(var.inputs["istio-addons-logging"].path)).values))]
  dynamic "set" {
    for_each = jsondecode(file(var.inputs["istio-addons-logging"].path)).sets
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
      condition     = filesha256(var.chart_paths["istio-addons-logging"]) == "7ca68d89b4da434aa445c385dd4068fa3426ab6acaae4a724e6832876763a971"
      error_message = "Logging chart package differs from the locked reference."
    }
    precondition {
      condition     = filesha256(var.inputs["istio-addons-logging"].path) == var.inputs["istio-addons-logging"].sha256
      error_message = "Compiled logging inputs changed after review."
    }
  }
  depends_on = [helm_release.elasticsearch]
}

resource "helm_release" "rancher_logging_crd" {
  name             = "rancher-logging-crd"
  chart            = var.chart_paths["rancher-logging-crd"]
  version          = "103.1.1+up4.4.0"
  namespace        = kubernetes_namespace_v1.logging.metadata[0].name
  create_namespace = false
  atomic           = true
  wait             = true
  wait_for_jobs    = true
  timeout          = 1200
  values           = [sensitive(jsonencode(jsondecode(file(var.inputs["rancher-logging-crd"].path)).values))]
  dynamic "set" {
    for_each = jsondecode(file(var.inputs["rancher-logging-crd"].path)).sets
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
      condition     = filesha256(var.chart_paths["rancher-logging-crd"]) == "9d7c9c189622fc98163d0b0219885c253c726c71ddb9304536b7d4e6f45f6cd2"
      error_message = "Logging chart package differs from the locked reference."
    }
    precondition {
      condition     = filesha256(var.inputs["rancher-logging-crd"].path) == var.inputs["rancher-logging-crd"].sha256
      error_message = "Compiled logging inputs changed after review."
    }
  }
  depends_on = [helm_release.istio_addons_logging]
}

resource "helm_release" "rancher_logging" {
  name             = "rancher-logging"
  chart            = var.chart_paths["rancher-logging"]
  version          = "103.1.1+up4.4.0"
  namespace        = kubernetes_namespace_v1.logging.metadata[0].name
  create_namespace = false
  atomic           = true
  wait             = true
  wait_for_jobs    = true
  timeout          = 1200
  values           = [sensitive(jsonencode(jsondecode(file(var.inputs["rancher-logging"].path)).values))]
  dynamic "set" {
    for_each = jsondecode(file(var.inputs["rancher-logging"].path)).sets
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
      condition     = filesha256(var.chart_paths["rancher-logging"]) == "f6257292b188098363303dbcf146b0ace536cd4592f4e90058cb4dc5f78bcf79"
      error_message = "Logging chart package differs from the locked reference."
    }
    precondition {
      condition     = filesha256(var.inputs["rancher-logging"].path) == var.inputs["rancher-logging"].sha256
      error_message = "Compiled logging inputs changed after review."
    }
  }
  depends_on = [helm_release.rancher_logging_crd]
}

output "handoff" {
  value = { namespace = kubernetes_namespace_v1.logging.metadata[0].name, last_release = helm_release.rancher_logging.name }
}

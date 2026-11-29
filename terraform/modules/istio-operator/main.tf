# The chart used by pinned Infra's istioctl 1.22.0 operator init, without its
# mutable download script. Package provenance is in istio-artifacts.json.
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
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }

resource "kubernetes_namespace_v1" "operator" {
  metadata {
    name = "istio-operator"
    labels = {
      created-by-sandbox-kit  = "true"
      sandbox-kit-environment = "${var.environment_id}-sandbox-kit"
    }
  }
}

resource "helm_release" "istio_operator" {
  name             = "istio-operator"
  chart            = var.chart_path
  version          = "1.22.0"
  namespace        = kubernetes_namespace_v1.operator.metadata[0].name
  create_namespace = false
  atomic           = true
  wait             = true
  timeout          = 600
  # The chart supports rendering CRDs as templates. This lets the same release
  # own and label them, rather than leaving Helm's install-only CRD side path.
  skip_crds = true
  values = [yamlencode({
    hub                     = "docker.io/istio"
    tag                     = "1.22.0"
    watchedNamespaces       = "istio-system"
    waitForResourcesTimeout = "300s"
    enableCRDTemplates      = true
  })]
  postrender {
    binary_path = "/usr/bin/python3"
    args        = [var.postrenderer_path, "--lock", var.lock_path, "--environment", var.environment_id]
  }
  lifecycle {
    precondition {
      condition     = filesha256(var.chart_path) == "6392806a0c19acd7ffeb63e0721273461475e39fc94ddb5bea23796724d1af49"
      error_message = "Use the verified, unchanged vendor Istio 1.22.0 operator chart."
    }
  }
}

output "handoff" {
  value = {
    namespace         = kubernetes_namespace_v1.operator.metadata[0].name
    release           = helm_release.istio_operator.name
    watched_namespace = "istio-system"
    version           = helm_release.istio_operator.version
  }
}

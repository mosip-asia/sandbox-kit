terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm       = { source = "hashicorp/helm", version = "= 2.17.0" }
    kubernetes = { source = "hashicorp/kubernetes", version = "= 2.36.0" }
  }
}

variable "chart_path" { type = string }
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }
variable "server" {
  type = string
  validation {
    condition     = can(cidrnetmask("${var.server}/32"))
    error_message = "Supply the support host's explicit IPv4 address."
  }
}
variable "domain" {
  type = string
  validation {
    condition     = contains([for env in values(module.kit.environments) : env.domain], var.domain)
    error_message = "Only the reviewed foundation harness domain is enabled."
  }
}
# Declared environments from sandbox-kit.config.json (D6); data only.
module "kit" {
  source = "../kit-environments"
}
variable "include_activemq" {
  type    = bool
  default = true
}
variable "environment_id" {
  type    = string
  default = null
  validation {
    condition     = var.environment_id == null ? true : can(regex("^[a-z][a-z0-9-]{0,38}[a-z0-9]$", var.environment_id)) && var.environment_id != "shared"
    error_message = "Use a valid non-shared environment identity."
  }
}
variable "mount_permissions" {
  type    = string
  default = "0777"
}

locals {
  # CSI retains its upstream defaults except for explicit harness behavior.
  # The harness has one all-role Linux node. The chart's control-plane switch
  # selects an empty role-label value, whereas RKE2 sets that value to "true".
  values = {
    controller          = { replicas = 1, runOnControlPlane = false, defaultOnDeletePolicy = "retain" }
    externalSnapshotter = { enabled = false, customResourceDefinitions = { enabled = false } }
    storageClass        = { create = false }
  }
  classes = merge({ nfs-csi = "/srv/nfs/mosip/${var.domain}" }, var.include_activemq ? { nfs-csi-activemq = "/srv/activemq" } : {})
  labels  = var.environment_id == null ? null : { created-by-sandbox-kit = "true", sandbox-kit-environment = "${var.environment_id}-sandbox-kit" }
}

resource "helm_release" "nfs" {
  name             = "csi-driver-nfs"
  namespace        = "kube-system"
  chart            = var.chart_path
  version          = "v4.7.0"
  create_namespace = false
  atomic           = true
  wait             = true
  timeout          = 600
  values           = [jsonencode(local.values)]
  postrender {
    binary_path = "/usr/bin/python3"
    args        = concat([var.postrenderer_path, "--lock", var.lock_path], var.environment_id == null ? [] : ["--environment", var.environment_id])
  }
  lifecycle {
    precondition {
      condition     = filesha256(var.chart_path) == "b629c5fa9543223339952d9f7c478189c2e8f8695846f513b8d2a45ded7a5ac9"
      error_message = "CSI must consume the retained, verified v4.7.0 package bytes."
    }
  }
}

resource "kubernetes_storage_class_v1" "nfs" {
  for_each = local.classes
  metadata {
    name        = each.key
    labels      = local.labels
    annotations = each.key == "nfs-csi" ? { "storageclass.kubernetes.io/is-default-class" = "true" } : {}
  }
  storage_provisioner = "nfs.csi.k8s.io"
  reclaim_policy      = "Retain"
  volume_binding_mode = "Immediate"
  mount_options       = ["nfsvers=4.1", "hard"]
  parameters = {
    server           = var.server
    share            = each.value
    subDir           = "$${pvc.metadata.namespace}/$${pvc.metadata.name}/$${pv.metadata.name}"
    mountPermissions = var.mount_permissions
    onDelete         = "retain"
  }
  depends_on = [helm_release.nfs]
}

output "handoff" {
  value = {
    storage_classes = keys(local.classes)
    database_owner  = var.include_activemq ? "external PostgreSQL 15 on support host, private port 5433; no database chart" : "database ownership is not asserted by the OBS storage driver"
    retention       = "PV directories and EBS persist. Cleanup requires an explicit reviewed retention/deletion decision."
    values          = local.values
  }
}

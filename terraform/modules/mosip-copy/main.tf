# Explicit target owners for pinned hook copies. No shell mutations.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    kubernetes = { source = "hashicorp/kubernetes", version = "= 2.36.0" }
  }
}
variable "copies" {
  type = map(object({ kind = string, name = string, source = string, target = string }))
}
variable "environment_id" { type = string }
locals {
  labels     = { created-by-sandbox-kit = "true", sandbox-kit-environment = "${var.environment_id}-sandbox-kit" }
  configmaps = { for key, row in var.copies : key => row if row.kind == "ConfigMap" }
  secrets    = { for key, row in var.copies : key => row if row.kind == "Secret" }
}
data "kubernetes_config_map_v1" "source" {
  for_each = local.configmaps
  metadata {
    name      = each.value.name
    namespace = each.value.source
  }
}
data "kubernetes_secret_v1" "source" {
  for_each = local.secrets
  metadata {
    name      = each.value.name
    namespace = each.value.source
  }
}
resource "kubernetes_config_map_v1" "target" {
  for_each = local.configmaps
  metadata {
    name      = each.value.name
    namespace = each.value.target
    labels    = local.labels
  }
  data        = data.kubernetes_config_map_v1.source[each.key].data
  binary_data = data.kubernetes_config_map_v1.source[each.key].binary_data
  lifecycle {
    precondition {
      condition     = try(length(data.kubernetes_config_map_v1.source[each.key].metadata[0].uid) > 0, false)
      error_message = "The native ConfigMap copy source must exist; never create an empty substitute."
    }
  }
}
resource "kubernetes_secret_v1" "target" {
  for_each = local.secrets
  metadata {
    name      = each.value.name
    namespace = each.value.target
    labels    = local.labels
  }
  # All pinned native hook copies are generic Opaque Secrets. Keep the immutable
  # type known even when an upstream release update defers the source read.
  type = "Opaque"
  data = sensitive(data.kubernetes_secret_v1.source[each.key].data)
  lifecycle {
    precondition {
      condition     = try(length(data.kubernetes_secret_v1.source[each.key].metadata[0].uid) > 0, false)
      error_message = "The native Secret copy source must exist; never create an empty substitute."
    }
    precondition {
      condition     = data.kubernetes_secret_v1.source[each.key].type == "Opaque"
      error_message = "Pinned native hook copies require an Opaque source Secret."
    }
  }
}

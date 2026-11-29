# Holds back dependent releases until a named initializer Job has succeeded.
#
# The Helm provider (2.17.0) passes wait_for_jobs to Helm only when it upgrades a release, never when it installs one, so on a first apply a release reports
# success while its Jobs are still running. Helm always waits for a hook Job, so this release is one hook Job that watches the target. It fails the apply when
# the target has failed or does not finish in time; a later apply creates the release again and checks again. It never changes or repeats the target.
# A gate that passed removes its own Job (hook-succeeded): verification rejects any workload in these namespaces that the reviewed contract does not list. A
# failed gate Job is kept, with its log, for diagnosis.
terraform {
  required_version = "= 1.16.0"
  required_providers {
    helm = { source = "hashicorp/helm", version = "= 2.17.0" }
  }
}

variable "environment_id" { type = string }
variable "namespace" { type = string }
variable "job" {
  type = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,41}[a-z0-9]$", var.job))
    error_message = "Name the initializer Job (at most 43 characters)."
  }
}
variable "lock_path" { type = string }
variable "timeout_seconds" {
  type    = number
  default = 1200
}

locals {
  name   = "kit-wait-${var.job}"
  labels = { created-by-sandbox-kit = "true", sandbox-kit-environment = "${var.environment_id}-sandbox-kit" }
  images = [for row in jsondecode(file(var.lock_path)).reference_image_manifests : row if row.image == "rancher/shell:v0.1.25" && row.status == "manifest_resolved"]
  image  = "${local.images[0].registry}/${local.images[0].repository}@${local.images[0].linux_amd64_digest}"
  # Succeeded: done. A Failed condition: stop at once. Anything else, including a Job that is not there yet: look again until the time is up.
  script   = <<-SCRIPT
    set -eu
    waited=0
    while :; do
      state=$(timeout 15s kubectl --namespace ${var.namespace} get job ${var.job} -o jsonpath='{.status.succeeded}/{.status.conditions[?(@.type=="Failed")].status}' 2>/dev/null || echo "/")
      case "$state" in
        */True) echo "Initializer Job ${var.job} has failed"; exit 1 ;;
        [1-9]*/*) echo "Initializer Job ${var.job} succeeded"; exit 0 ;;
      esac
      if [ "$waited" -ge ${var.timeout_seconds} ]; then echo "Initializer Job ${var.job} did not succeed in ${var.timeout_seconds} seconds"; exit 1; fi
      sleep 5
      waited=$((waited + 5))
    done
  SCRIPT
  metadata = { name = local.name, namespace = var.namespace, labels = local.labels }
}

resource "helm_release" "gate" {
  name             = local.name
  chart            = "${path.module}/../prerequisite-manifests/chart"
  version          = "0.1.0"
  namespace        = var.namespace
  create_namespace = false
  atomic           = true
  wait             = true
  timeout          = var.timeout_seconds + 120
  values = [yamlencode({ resources = [
    { apiVersion = "v1", kind = "ServiceAccount", metadata = local.metadata },
    { apiVersion = "rbac.authorization.k8s.io/v1", kind = "Role", metadata = local.metadata,
    rules = [{ apiGroups = ["batch"], resources = ["jobs"], resourceNames = [var.job], verbs = ["get"] }] },
    { apiVersion = "rbac.authorization.k8s.io/v1", kind = "RoleBinding", metadata = local.metadata,
      roleRef    = { apiGroup = "rbac.authorization.k8s.io", kind = "Role", name = local.name },
    subjects = [{ kind = "ServiceAccount", name = local.name, namespace = var.namespace }] },
    { apiVersion = "batch/v1", kind = "Job",
      metadata   = merge(local.metadata, { annotations = { "helm.sh/hook" = "post-install,post-upgrade", "helm.sh/hook-delete-policy" = "before-hook-creation,hook-succeeded" } }),
      spec = { backoffLimit = 0, activeDeadlineSeconds = var.timeout_seconds + 60, template = {
        metadata = { labels = local.labels, annotations = { "sidecar.istio.io/inject" = "false" } },
        spec = { restartPolicy = "Never", serviceAccountName = local.name, securityContext = { runAsNonRoot = false, runAsUser = 0 },
    containers = [{ name = "wait", image = local.image, command = ["/bin/sh", "-c", local.script] }] } } } },
  ] })]
  lifecycle {
    precondition {
      condition     = length(local.images) == 1
      error_message = "The lock must resolve the one reviewed shell image."
    }
  }
}

output "handoff" {
  value = { release = helm_release.gate.name, job = var.job, namespace = var.namespace }
}

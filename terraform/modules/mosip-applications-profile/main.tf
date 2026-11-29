# Prototype: a selection profile's MOSIP releases in fixed ordered tiers. Not wired into any layer.
# The plan (terraform/profiles/<profile>/tiers.json) is generated from the profile's
# selection.json by scripts/implementation/profile_tiers.py; never edit it by hand.
# Any registered selection profile can use this module; the module declares ten
# tier blocks and the generator refuses a selection that needs more.
#
# Each tier block installs its releases in parallel and waits for the previous
# tier and for the Job gate after it. A gate reads the initializer Jobs a later
# tier waits for and fails the run unless each has succeeded, so keymanager can
# never start before kernel-keygen completes (KER-KMA-004), nor IDA before
# ida-keygen, identity before idrepo-saltgen, or the file server before the
# onboarder ida Job. Helm's own wait_for_jobs stays on in mosip-release; the gate
# also covers recovery passes where a release already exists.
#
# mosip-release accepts layer "mosip" for any environment declared in
# sandbox-kit.config.json (D6); this module passes its environment through unchanged.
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
    condition     = can(regex("^[a-z][a-z0-9-]{1,39}$", var.environment_id))
    error_message = "Use a lower-case environment id from the Kit configuration."
  }
}
variable "kubeconfig_path" { type = string }
variable "kubectl_path" { type = string }
variable "chart_paths" { type = map(string) }
variable "inputs" { type = map(object({ path = string, sha256 = string })) }
variable "lock_path" { type = string }
variable "integration_lock_path" {
  type    = string
  default = null
}
variable "postrenderer_path" { type = string }
variable "profile" {
  type = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,39}$", var.profile)) && var.profile != "rdi-reference"
    error_message = "Use a registered selection profile; rdi-reference keeps the reference module."
  }
}
variable "plan_path" {
  type        = string
  description = "Generated tiers.json of the selection profile."
}

locals {
  plan         = jsondecode(file(var.plan_path))
  labels       = { created-by-sandbox-kit = "true", sandbox-kit-environment = "${var.environment_id}-sandbox-kit" }
  release_lock = var.integration_lock_path == null ? var.lock_path : var.integration_lock_path
  routing      = { for key, value in jsondecode(file("${path.module}/../mosip-applications/routing.json")) : key => value if contains(local.plan.routing_keys, key) }
  retained     = jsondecode(file(var.inputs["conf-secrets"].path)).data
  releases     = merge([for tier in values(local.plan.tiers) : tier]...)
}

resource "kubernetes_namespace_v1" "application" {
  for_each = local.plan.namespaces
  metadata {
    name   = each.key
    labels = merge(local.labels, each.value.istio_injection ? { istio-injection = "enabled" } : {})
  }
  lifecycle {
    precondition {
      condition     = local.plan.profile == var.profile && local.plan.tier_blocks == 10 && length(local.plan.tiers) == 10
      error_message = "The tier plan must belong to this profile and fill exactly the ten declared tier blocks."
    }
    precondition {
      condition     = alltrue([for name in keys(local.releases) : contains(keys(var.inputs), name) && contains(keys(var.chart_paths), name)])
      error_message = "Every selected release needs one reviewed compiled input and one locked chart."
    }
  }
}

# Same retained-credential owner as the reference module: the conf-secrets chart
# regenerates twenty values at each render, so it is never installed.
resource "kubernetes_secret_v1" "conf" {
  metadata {
    name      = "conf-secrets-various"
    namespace = kubernetes_namespace_v1.application["conf-secrets"].metadata[0].name
    labels    = local.labels
  }
  type = "Opaque"
  data = sensitive(local.retained)
  lifecycle {
    precondition {
      condition     = filesha256(var.inputs["conf-secrets"].path) == var.inputs["conf-secrets"].sha256 && length(keys(local.retained)) == 20
      error_message = "Bind all twenty retained credentials from the reviewed input."
    }
  }
}

module "config_copies" {
  source         = "../mosip-copy"
  environment_id = var.environment_id
  copies         = local.plan.copies.config
  depends_on     = [kubernetes_namespace_v1.application, kubernetes_secret_v1.conf]
}

module "tier_01" {
  source            = "../mosip-release"
  for_each          = local.plan.tiers["01"]
  release           = each.key
  namespace         = each.value.namespace
  environment_id    = var.environment_id
  chart_path        = var.chart_paths[each.key]
  input_path        = var.inputs[each.key].path
  input_sha256      = var.inputs[each.key].sha256
  lock_path         = local.release_lock
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.config_copies]
}

# artifactory-share and config-server-share exist only after tier 1.
module "shared_copies" {
  source         = "../mosip-copy"
  environment_id = var.environment_id
  copies         = local.plan.copies.shared
  depends_on     = [module.tier_01]
}

resource "terraform_data" "wait_after_01" {
  for_each         = local.plan.gates_after["01"]
  triggers_replace = [each.key, each.value.namespace]
  provisioner "local-exec" {
    command = "python3 ${path.module}/../../../scripts/operations/wait_for_initializer_job.py"
    environment = {
      KIT_KUBECTL_PATH             = var.kubectl_path
      KIT_KUBECONFIG_PATH          = var.kubeconfig_path
      KIT_JOB_NAMESPACE            = each.value.namespace
      KIT_JOB_NAME                 = each.key
      KIT_JOB_WAIT_TIMEOUT_SECONDS = "1200"
    }
  }
  depends_on = [module.tier_01]
}

resource "kubernetes_manifest" "routing" {
  for_each   = local.routing
  manifest   = merge(each.value, { metadata = merge(each.value.metadata, { labels = local.labels }) })
  depends_on = [module.shared_copies]
}

data "kubernetes_resource" "gate_after_01" {
  for_each    = local.plan.gates_after["01"]
  api_version = "batch/v1"
  kind        = "Job"
  metadata {
    name      = each.key
    namespace = each.value.namespace
  }
  depends_on = [module.tier_01, terraform_data.wait_after_01]
  lifecycle {
    postcondition {
      condition     = coalesce(try(self.object.status.succeeded, 0), 0) >= 1
      error_message = "An initializer Job a later tier waits for has not succeeded (a failed Job has no succeeded count; inspect its pod logs)."
    }
  }
}

module "tier_02" {
  source            = "../mosip-release"
  for_each          = local.plan.tiers["02"]
  release           = each.key
  namespace         = each.value.namespace
  environment_id    = var.environment_id
  chart_path        = var.chart_paths[each.key]
  input_path        = var.inputs[each.key].path
  input_sha256      = var.inputs[each.key].sha256
  lock_path         = local.release_lock
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.tier_01, data.kubernetes_resource.gate_after_01, kubernetes_manifest.routing]
}

resource "terraform_data" "wait_after_02" {
  for_each         = local.plan.gates_after["02"]
  triggers_replace = [each.key, each.value.namespace]
  provisioner "local-exec" {
    command = "python3 ${path.module}/../../../scripts/operations/wait_for_initializer_job.py"
    environment = {
      KIT_KUBECTL_PATH             = var.kubectl_path
      KIT_KUBECONFIG_PATH          = var.kubeconfig_path
      KIT_JOB_NAMESPACE            = each.value.namespace
      KIT_JOB_NAME                 = each.key
      KIT_JOB_WAIT_TIMEOUT_SECONDS = "1200"
    }
  }
  depends_on = [module.tier_02]
}

data "kubernetes_resource" "gate_after_02" {
  for_each    = local.plan.gates_after["02"]
  api_version = "batch/v1"
  kind        = "Job"
  metadata {
    name      = each.key
    namespace = each.value.namespace
  }
  depends_on = [module.tier_02, terraform_data.wait_after_02]
  lifecycle {
    postcondition {
      condition     = coalesce(try(self.object.status.succeeded, 0), 0) >= 1
      error_message = "An initializer Job a later tier waits for has not succeeded (a failed Job has no succeeded count; inspect its pod logs)."
    }
  }
}

module "tier_03" {
  source            = "../mosip-release"
  for_each          = local.plan.tiers["03"]
  release           = each.key
  namespace         = each.value.namespace
  environment_id    = var.environment_id
  chart_path        = var.chart_paths[each.key]
  input_path        = var.inputs[each.key].path
  input_sha256      = var.inputs[each.key].sha256
  lock_path         = local.release_lock
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.tier_02, data.kubernetes_resource.gate_after_02]
}

resource "terraform_data" "wait_after_03" {
  for_each         = local.plan.gates_after["03"]
  triggers_replace = [each.key, each.value.namespace]
  provisioner "local-exec" {
    command = "python3 ${path.module}/../../../scripts/operations/wait_for_initializer_job.py"
    environment = {
      KIT_KUBECTL_PATH             = var.kubectl_path
      KIT_KUBECONFIG_PATH          = var.kubeconfig_path
      KIT_JOB_NAMESPACE            = each.value.namespace
      KIT_JOB_NAME                 = each.key
      KIT_JOB_WAIT_TIMEOUT_SECONDS = "1200"
    }
  }
  depends_on = [module.tier_03]
}

data "kubernetes_resource" "gate_after_03" {
  for_each    = local.plan.gates_after["03"]
  api_version = "batch/v1"
  kind        = "Job"
  metadata {
    name      = each.key
    namespace = each.value.namespace
  }
  depends_on = [module.tier_03, terraform_data.wait_after_03]
  lifecycle {
    postcondition {
      condition     = coalesce(try(self.object.status.succeeded, 0), 0) >= 1
      error_message = "An initializer Job a later tier waits for has not succeeded (a failed Job has no succeeded count; inspect its pod logs)."
    }
  }
}

module "tier_04" {
  source            = "../mosip-release"
  for_each          = local.plan.tiers["04"]
  release           = each.key
  namespace         = each.value.namespace
  environment_id    = var.environment_id
  chart_path        = var.chart_paths[each.key]
  input_path        = var.inputs[each.key].path
  input_sha256      = var.inputs[each.key].sha256
  lock_path         = local.release_lock
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.tier_03, data.kubernetes_resource.gate_after_03]
}

resource "terraform_data" "wait_after_04" {
  for_each         = local.plan.gates_after["04"]
  triggers_replace = [each.key, each.value.namespace]
  provisioner "local-exec" {
    command = "python3 ${path.module}/../../../scripts/operations/wait_for_initializer_job.py"
    environment = {
      KIT_KUBECTL_PATH             = var.kubectl_path
      KIT_KUBECONFIG_PATH          = var.kubeconfig_path
      KIT_JOB_NAMESPACE            = each.value.namespace
      KIT_JOB_NAME                 = each.key
      KIT_JOB_WAIT_TIMEOUT_SECONDS = "1200"
    }
  }
  depends_on = [module.tier_04]
}

data "kubernetes_resource" "gate_after_04" {
  for_each    = local.plan.gates_after["04"]
  api_version = "batch/v1"
  kind        = "Job"
  metadata {
    name      = each.key
    namespace = each.value.namespace
  }
  depends_on = [module.tier_04, terraform_data.wait_after_04]
  lifecycle {
    postcondition {
      condition     = coalesce(try(self.object.status.succeeded, 0), 0) >= 1
      error_message = "An initializer Job a later tier waits for has not succeeded (a failed Job has no succeeded count; inspect its pod logs)."
    }
  }
}

module "tier_05" {
  source            = "../mosip-release"
  for_each          = local.plan.tiers["05"]
  release           = each.key
  namespace         = each.value.namespace
  environment_id    = var.environment_id
  chart_path        = var.chart_paths[each.key]
  input_path        = var.inputs[each.key].path
  input_sha256      = var.inputs[each.key].sha256
  lock_path         = local.release_lock
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.tier_04, data.kubernetes_resource.gate_after_04]
}

resource "terraform_data" "wait_after_05" {
  for_each         = local.plan.gates_after["05"]
  triggers_replace = [each.key, each.value.namespace]
  provisioner "local-exec" {
    command = "python3 ${path.module}/../../../scripts/operations/wait_for_initializer_job.py"
    environment = {
      KIT_KUBECTL_PATH             = var.kubectl_path
      KIT_KUBECONFIG_PATH          = var.kubeconfig_path
      KIT_JOB_NAMESPACE            = each.value.namespace
      KIT_JOB_NAME                 = each.key
      KIT_JOB_WAIT_TIMEOUT_SECONDS = "1200"
    }
  }
  depends_on = [module.tier_05]
}

data "kubernetes_resource" "gate_after_05" {
  for_each    = local.plan.gates_after["05"]
  api_version = "batch/v1"
  kind        = "Job"
  metadata {
    name      = each.key
    namespace = each.value.namespace
  }
  depends_on = [module.tier_05, terraform_data.wait_after_05]
  lifecycle {
    postcondition {
      condition     = coalesce(try(self.object.status.succeeded, 0), 0) >= 1
      error_message = "An initializer Job a later tier waits for has not succeeded (a failed Job has no succeeded count; inspect its pod logs)."
    }
  }
}

module "tier_06" {
  source            = "../mosip-release"
  for_each          = local.plan.tiers["06"]
  release           = each.key
  namespace         = each.value.namespace
  environment_id    = var.environment_id
  chart_path        = var.chart_paths[each.key]
  input_path        = var.inputs[each.key].path
  input_sha256      = var.inputs[each.key].sha256
  lock_path         = local.release_lock
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.tier_05, data.kubernetes_resource.gate_after_05]
}

resource "terraform_data" "wait_after_06" {
  for_each         = local.plan.gates_after["06"]
  triggers_replace = [each.key, each.value.namespace]
  provisioner "local-exec" {
    command = "python3 ${path.module}/../../../scripts/operations/wait_for_initializer_job.py"
    environment = {
      KIT_KUBECTL_PATH             = var.kubectl_path
      KIT_KUBECONFIG_PATH          = var.kubeconfig_path
      KIT_JOB_NAMESPACE            = each.value.namespace
      KIT_JOB_NAME                 = each.key
      KIT_JOB_WAIT_TIMEOUT_SECONDS = "1200"
    }
  }
  depends_on = [module.tier_06]
}

data "kubernetes_resource" "gate_after_06" {
  for_each    = local.plan.gates_after["06"]
  api_version = "batch/v1"
  kind        = "Job"
  metadata {
    name      = each.key
    namespace = each.value.namespace
  }
  depends_on = [module.tier_06, terraform_data.wait_after_06]
  lifecycle {
    postcondition {
      condition     = coalesce(try(self.object.status.succeeded, 0), 0) >= 1
      error_message = "An initializer Job a later tier waits for has not succeeded (a failed Job has no succeeded count; inspect its pod logs)."
    }
  }
}

module "tier_07" {
  source            = "../mosip-release"
  for_each          = local.plan.tiers["07"]
  release           = each.key
  namespace         = each.value.namespace
  environment_id    = var.environment_id
  chart_path        = var.chart_paths[each.key]
  input_path        = var.inputs[each.key].path
  input_sha256      = var.inputs[each.key].sha256
  lock_path         = local.release_lock
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.tier_06, data.kubernetes_resource.gate_after_06]
}

resource "terraform_data" "wait_after_07" {
  for_each         = local.plan.gates_after["07"]
  triggers_replace = [each.key, each.value.namespace]
  provisioner "local-exec" {
    command = "python3 ${path.module}/../../../scripts/operations/wait_for_initializer_job.py"
    environment = {
      KIT_KUBECTL_PATH             = var.kubectl_path
      KIT_KUBECONFIG_PATH          = var.kubeconfig_path
      KIT_JOB_NAMESPACE            = each.value.namespace
      KIT_JOB_NAME                 = each.key
      KIT_JOB_WAIT_TIMEOUT_SECONDS = "1200"
    }
  }
  depends_on = [module.tier_07]
}

data "kubernetes_resource" "gate_after_07" {
  for_each    = local.plan.gates_after["07"]
  api_version = "batch/v1"
  kind        = "Job"
  metadata {
    name      = each.key
    namespace = each.value.namespace
  }
  depends_on = [module.tier_07, terraform_data.wait_after_07]
  lifecycle {
    postcondition {
      condition     = coalesce(try(self.object.status.succeeded, 0), 0) >= 1
      error_message = "An initializer Job a later tier waits for has not succeeded (a failed Job has no succeeded count; inspect its pod logs)."
    }
  }
}

module "tier_08" {
  source            = "../mosip-release"
  for_each          = local.plan.tiers["08"]
  release           = each.key
  namespace         = each.value.namespace
  environment_id    = var.environment_id
  chart_path        = var.chart_paths[each.key]
  input_path        = var.inputs[each.key].path
  input_sha256      = var.inputs[each.key].sha256
  lock_path         = local.release_lock
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.tier_07, data.kubernetes_resource.gate_after_07]
}

resource "terraform_data" "wait_after_08" {
  for_each         = local.plan.gates_after["08"]
  triggers_replace = [each.key, each.value.namespace]
  provisioner "local-exec" {
    command = "python3 ${path.module}/../../../scripts/operations/wait_for_initializer_job.py"
    environment = {
      KIT_KUBECTL_PATH             = var.kubectl_path
      KIT_KUBECONFIG_PATH          = var.kubeconfig_path
      KIT_JOB_NAMESPACE            = each.value.namespace
      KIT_JOB_NAME                 = each.key
      KIT_JOB_WAIT_TIMEOUT_SECONDS = "1200"
    }
  }
  depends_on = [module.tier_08]
}

data "kubernetes_resource" "gate_after_08" {
  for_each    = local.plan.gates_after["08"]
  api_version = "batch/v1"
  kind        = "Job"
  metadata {
    name      = each.key
    namespace = each.value.namespace
  }
  depends_on = [module.tier_08, terraform_data.wait_after_08]
  lifecycle {
    postcondition {
      condition     = coalesce(try(self.object.status.succeeded, 0), 0) >= 1
      error_message = "An initializer Job a later tier waits for has not succeeded (a failed Job has no succeeded count; inspect its pod logs)."
    }
  }
}

module "tier_09" {
  source            = "../mosip-release"
  for_each          = local.plan.tiers["09"]
  release           = each.key
  namespace         = each.value.namespace
  environment_id    = var.environment_id
  chart_path        = var.chart_paths[each.key]
  input_path        = var.inputs[each.key].path
  input_sha256      = var.inputs[each.key].sha256
  lock_path         = local.release_lock
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.tier_08, data.kubernetes_resource.gate_after_08]
}

resource "terraform_data" "wait_after_09" {
  for_each         = local.plan.gates_after["09"]
  triggers_replace = [each.key, each.value.namespace]
  provisioner "local-exec" {
    command = "python3 ${path.module}/../../../scripts/operations/wait_for_initializer_job.py"
    environment = {
      KIT_KUBECTL_PATH             = var.kubectl_path
      KIT_KUBECONFIG_PATH          = var.kubeconfig_path
      KIT_JOB_NAMESPACE            = each.value.namespace
      KIT_JOB_NAME                 = each.key
      KIT_JOB_WAIT_TIMEOUT_SECONDS = "1200"
    }
  }
  depends_on = [module.tier_09]
}

data "kubernetes_resource" "gate_after_09" {
  for_each    = local.plan.gates_after["09"]
  api_version = "batch/v1"
  kind        = "Job"
  metadata {
    name      = each.key
    namespace = each.value.namespace
  }
  depends_on = [module.tier_09, terraform_data.wait_after_09]
  lifecycle {
    postcondition {
      condition     = coalesce(try(self.object.status.succeeded, 0), 0) >= 1
      error_message = "An initializer Job a later tier waits for has not succeeded (a failed Job has no succeeded count; inspect its pod logs)."
    }
  }
}

module "tier_10" {
  source            = "../mosip-release"
  for_each          = local.plan.tiers["10"]
  release           = each.key
  namespace         = each.value.namespace
  environment_id    = var.environment_id
  chart_path        = var.chart_paths[each.key]
  input_path        = var.inputs[each.key].path
  input_sha256      = var.inputs[each.key].sha256
  lock_path         = local.release_lock
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.tier_09, data.kubernetes_resource.gate_after_09]
}

output "handoff" {
  value = {
    releases         = length(local.releases)
    tiers            = length([for tier in values(local.plan.tiers) : tier if length(tier) > 0])
    gated_jobs       = sort(flatten([for gates in values(local.plan.gates_after) : keys(gates)]))
    runtime_accepted = false
    actions_enabled  = false
  }
}

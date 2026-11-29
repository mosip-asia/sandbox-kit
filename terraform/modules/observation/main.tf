# Pinned Infra OBS releases. Auth/import and generated system components remain gated.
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
    condition     = try(var.environment_id == module.kit.reference.id, false)
    error_message = "This prepared reference owner is scoped to the registered reference environment."
  }
}
# Declared environments from sandbox-kit.config.json (D6); data only.
module "kit" {
  source = "../kit-environments"
}
variable "chart_paths" { type = map(string) }
variable "inputs" { type = map(object({ path = string, sha256 = string })) }
variable "lock_path" { type = string }
variable "postrenderer_path" { type = string }
resource "kubernetes_namespace_v1" "obs" {
  for_each = toset(["ingress-nginx", "cattle-system", "keycloak"])
  metadata {
    name = each.key
    labels = {
      created-by-sandbox-kit  = "true"
      sandbox-kit-environment = "${var.environment_id}-sandbox-kit"
    }
  }
}

resource "helm_release" "ingress_nginx" {
  name             = "ingress-nginx"
  chart            = var.chart_paths["ingress-nginx"]
  version          = "4.10.0"
  namespace        = kubernetes_namespace_v1.obs["ingress-nginx"].metadata[0].name
  create_namespace = false
  atomic           = true
  wait             = true
  wait_for_jobs    = true
  timeout          = 1200
  values           = [sensitive(jsonencode(jsondecode(file(var.inputs["ingress-nginx"].path)).values))]
  postrender {
    binary_path = "/usr/bin/python3"
    args        = [var.postrenderer_path, "--lock", var.lock_path, "--environment", var.environment_id]
  }
  lifecycle {
    precondition {
      condition     = filesha256(var.chart_paths["ingress-nginx"]) == "74f6590786bee20295bbe76f914514d9a111d7e9317acf13d26de482ae8abc1a"
      error_message = "OBS chart package differs from the pinned source."
    }
    precondition {
      condition     = filesha256(var.inputs["ingress-nginx"].path) == var.inputs["ingress-nginx"].sha256 && jsondecode(file(var.inputs["ingress-nginx"].path)).version == "4.10.0" && jsondecode(file(var.inputs["ingress-nginx"].path)).namespace == "ingress-nginx"
      error_message = "OBS compiled input differs from its reviewed hash or release identity."
    }
  }
}

# Rancher's chart owns rancher-config; the post-renderer supplies locked controller values.
resource "helm_release" "rancher" {
  name             = "rancher"
  chart            = var.chart_paths["rancher"]
  version          = "2.8.3"
  namespace        = kubernetes_namespace_v1.obs["cattle-system"].metadata[0].name
  create_namespace = false
  atomic           = true
  wait             = true
  wait_for_jobs    = true
  timeout          = 1200
  values           = [sensitive(jsonencode(jsondecode(file(var.inputs["rancher"].path)).values))]
  postrender {
    binary_path = "/usr/bin/python3"
    args        = [var.postrenderer_path, "--lock", var.lock_path, "--environment", var.environment_id, "--rancher-system-values"]
  }
  lifecycle {
    precondition {
      condition     = jsondecode(file(var.inputs["rancher"].path)).values.hostname == "rancher.${module.kit.reference.domain}" && jsondecode(file(var.inputs["rancher"].path)).values.tls == "external" && jsondecode(file(var.inputs["rancher"].path)).values.useBundledSystemChart == true
      error_message = "Rancher must use the reviewed private external TLS endpoint."
    }
    precondition {
      condition     = filesha256(var.chart_paths["rancher"]) == "88f800c1174ba34c0027e6eab365a546ef409c8361670d244e8553a024fd23a2"
      error_message = "OBS chart package differs from the pinned source."
    }
    precondition {
      condition     = filesha256(var.inputs["rancher"].path) == var.inputs["rancher"].sha256 && jsondecode(file(var.inputs["rancher"].path)).version == "2.8.3" && jsondecode(file(var.inputs["rancher"].path)).namespace == "cattle-system"
      error_message = "OBS compiled input differs from its reviewed hash or release identity."
    }
  }
  depends_on = [helm_release.ingress_nginx]
}

resource "helm_release" "keycloak" {
  name             = "keycloak"
  chart            = var.chart_paths["keycloak"]
  version          = "7.1.18"
  namespace        = kubernetes_namespace_v1.obs["keycloak"].metadata[0].name
  create_namespace = false
  atomic           = true
  wait             = true
  wait_for_jobs    = true
  timeout          = 1200
  values           = [sensitive(jsonencode(jsondecode(file(var.inputs["keycloak"].path)).values))]
  postrender {
    binary_path = "/usr/bin/python3"
    args        = [var.postrenderer_path, "--lock", var.lock_path, "--environment", var.environment_id]
  }
  lifecycle {
    precondition {
      condition     = jsondecode(file(var.inputs["keycloak"].path)).values.ingress.hostname == "iam-observ.${module.kit.reference.domain}"
      error_message = "OBS IAM must not collide with main MOSIP IAM."
    }
    precondition {
      condition     = filesha256(var.chart_paths["keycloak"]) == "91371a789b6b42c7b9d550ee7f45cef2460ac8cedbb9e22725e83033e8ba65bc"
      error_message = "OBS chart package differs from the pinned source."
    }
    precondition {
      condition     = filesha256(var.inputs["keycloak"].path) == var.inputs["keycloak"].sha256 && jsondecode(file(var.inputs["keycloak"].path)).version == "7.1.18" && jsondecode(file(var.inputs["keycloak"].path)).namespace == "keycloak"
      error_message = "OBS compiled input differs from its reviewed hash or release identity."
    }
  }
  depends_on = [helm_release.rancher]
}

output "handoff" {
  value = {
    rancher_host                       = "rancher.${module.kit.reference.domain}"
    auth_host                          = "iam-observ.${module.kit.reference.domain}"
    runtime_accepted                   = false
    cluster_import_implemented         = false
    generated_system_components_locked = false
  }
}

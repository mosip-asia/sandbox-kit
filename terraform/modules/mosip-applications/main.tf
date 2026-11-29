# Pinned Infra Java 21 selection. Runtime acceptance and Actions remain gated.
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
    error_message = "Only the prepared reference environment is supported."
  }
}
# Declared environments from sandbox-kit.config.json (D6); data only.
module "kit" {
  source = "../kit-environments"
}
variable "chart_paths" { type = map(string) }
variable "inputs" { type = map(object({ path = string, sha256 = string })) }
variable "lock_path" { type = string }
variable "integration_lock_path" {
  type    = string
  default = null
}
variable "postrenderer_path" { type = string }
locals {
  labels     = { created-by-sandbox-kit = "true", sandbox-kit-environment = "${var.environment_id}-sandbox-kit" }
  namespaces = ["abis", "admin", "artifactory", "biosdk", "conf-secrets", "config-server", "datashare", "digitalcard", "ida", "idrepo", "kernel", "keymanager", "masterdata-loader", "mock-smtp", "mosip-file-server", "onboarder", "packetmanager", "pms", "prereg", "print", "regclient", "regproc", "resident", "websub"]
  injection  = ["keymanager", "websub", "mock-smtp", "kernel", "digitalcard", "biosdk", "packetmanager", "datashare", "abis", "admin", "ida", "idrepo", "pms", "print", "regproc", "regclient", "config-server", "resident", "artifactory"]
  routing    = jsondecode(file("${path.module}/routing.json"))
  retained   = jsondecode(file(var.inputs["conf-secrets"].path)).data
  conf_chart = one([for chart in jsondecode(file(var.lock_path)).charts : chart if anytrue([for use in chart.uses : use.layer == "mosip" && use.release == "conf-secrets"])])
}
resource "kubernetes_namespace_v1" "application" {
  for_each = toset(local.namespaces)
  metadata {
    name   = each.key
    labels = merge(local.labels, contains(local.injection, each.key) ? { istio-injection = "enabled" } : each.key == "prereg" ? { istio-injection = "disabled" } : {})
  }
  # These exact controller fields may already be in state from earlier namespace creation.
  lifecycle {
    ignore_changes = [
      metadata[0].annotations["cattle.io/status"],
      metadata[0].annotations["lifecycle.cattle.io/create.namespace-auth"],
      metadata[0].annotations["field.cattle.io/projectId"],
      metadata[0].annotations["management.cattle.io/no-default-sa-token"],
      metadata[0].labels["field.cattle.io/projectId"],
    ]
  }
}
# The unchanged conf-secrets package is reviewed for provenance but is not
# installed: its template regenerates twenty sensitive values at each render.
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
      condition     = filesha256(var.inputs["conf-secrets"].path) == var.inputs["conf-secrets"].sha256 && toset(keys(local.retained)) == toset(["ida-websub-authtype-callback-secret", "ida-websub-credential-issue-callback-secret", "ida-websub-partner-service-callback-secret", "ida-websub-ca-certificate-callback-secret", "ida-websub-hotlist-callback-secret", "ida-websub-masterdata-templates-callback-secret", "ida-websub-masterdata-titles-callback-secret", "idrepo-websub-vid-credential-update-secret", "mosip-kernel-tokenid-uin-salt", "mosip-kernel-tokenid-partnercode-salt", "print-websub-hub-secret", "hub-secret-encryption-key", "resident-websub-authtype-status-secret", "resident-websub-auth-transaction-status-secret", "resident-websub-credential-status-update-secret", "resident-websub-regproc-workflow-complete-secret", "mosip-resident-request-credential-encryption-key", "idrepo-websub-remove-id-status-secret", "mosip-ida-kyc-token-secret", "mosip-partner-crypto-p12-password"]) && alltrue([for name, value in local.retained : name == "mosip-partner-crypto-p12-password" ? length(value) >= 32 : name == "mosip-ida-kyc-token-secret" ? can(regex("^[A-Za-z0-9]{32}$", base64decode(value))) : can(regex("^[A-Za-z0-9]{16}$", value))]) && filesha256(var.chart_paths["conf-secrets"]) == local.conf_chart.sha256
      error_message = "Bind all twenty retained credentials in their native source formats and unchanged chart provenance."
    }
  }
}

module "config_copies" {
  source         = "../mosip-copy"
  environment_id = var.environment_id
  copies = jsondecode(<<-JSON
{
  "ConfigMap/config-server/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "config-server"
  },
  "ConfigMap/config-server/keycloak-host": {
    "kind": "ConfigMap",
    "name": "keycloak-host",
    "source": "keycloak",
    "target": "config-server"
  },
  "ConfigMap/config-server/activemq-activemq-artemis-share": {
    "kind": "ConfigMap",
    "name": "activemq-activemq-artemis-share",
    "source": "activemq",
    "target": "config-server"
  },
  "ConfigMap/config-server/s3": {
    "kind": "ConfigMap",
    "name": "s3",
    "source": "s3",
    "target": "config-server"
  },
  "ConfigMap/config-server/msg-gateway": {
    "kind": "ConfigMap",
    "name": "msg-gateway",
    "source": "msg-gateways",
    "target": "config-server"
  },
  "ConfigMap/config-server/postgres-setup-config": {
    "kind": "ConfigMap",
    "name": "postgres-setup-config",
    "source": "postgres",
    "target": "config-server"
  },
  "Secret/config-server/db-common-secrets": {
    "kind": "Secret",
    "name": "db-common-secrets",
    "source": "postgres",
    "target": "config-server"
  },
  "Secret/config-server/keycloak": {
    "kind": "Secret",
    "name": "keycloak",
    "source": "keycloak",
    "target": "config-server"
  },
  "Secret/config-server/keycloak-client-secrets": {
    "kind": "Secret",
    "name": "keycloak-client-secrets",
    "source": "keycloak",
    "target": "config-server"
  },
  "Secret/config-server/activemq-activemq-artemis": {
    "kind": "Secret",
    "name": "activemq-activemq-artemis",
    "source": "activemq",
    "target": "config-server"
  },
  "Secret/config-server/softhsm-kernel": {
    "kind": "Secret",
    "name": "softhsm-kernel",
    "source": "softhsm",
    "target": "config-server"
  },
  "Secret/config-server/softhsm-ida": {
    "kind": "Secret",
    "name": "softhsm-ida",
    "source": "softhsm",
    "target": "config-server"
  },
  "Secret/config-server/s3": {
    "kind": "Secret",
    "name": "s3",
    "source": "s3",
    "target": "config-server"
  },
  "Secret/config-server/msg-gateway": {
    "kind": "Secret",
    "name": "msg-gateway",
    "source": "msg-gateways",
    "target": "config-server"
  },
  "Secret/config-server/mosip-captcha": {
    "kind": "Secret",
    "name": "mosip-captcha",
    "source": "captcha",
    "target": "config-server"
  },
  "Secret/config-server/conf-secrets-various": {
    "kind": "Secret",
    "name": "conf-secrets-various",
    "source": "conf-secrets",
    "target": "config-server"
  }
}
JSON
  )
  depends_on = [kubernetes_namespace_v1.application, kubernetes_secret_v1.conf]
}

module "config_server" {
  source            = "../mosip-release"
  release           = "config-server"
  namespace         = "config-server"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["config-server"]
  input_path        = var.inputs["config-server"].path
  input_sha256      = var.inputs["config-server"].sha256
  lock_path         = var.integration_lock_path == null ? var.lock_path : var.integration_lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.config_copies]
}

module "artifactory" {
  source            = "../mosip-release"
  release           = "artifactory"
  namespace         = "artifactory"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["artifactory"]
  input_path        = var.inputs["artifactory"].path
  input_sha256      = var.inputs["artifactory"].sha256
  lock_path         = var.integration_lock_path == null ? var.lock_path : var.integration_lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.config_server]
}

module "common_copies" {
  source         = "../mosip-copy"
  environment_id = var.environment_id
  copies = jsondecode(<<-JSON
{
  "ConfigMap/keymanager/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "keymanager"
  },
  "ConfigMap/keymanager/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "keymanager"
  },
  "ConfigMap/keymanager/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "keymanager"
  },
  "ConfigMap/websub/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "websub"
  },
  "ConfigMap/websub/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "websub"
  },
  "ConfigMap/websub/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "websub"
  },
  "ConfigMap/mock-smtp/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "mock-smtp"
  },
  "ConfigMap/mock-smtp/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "mock-smtp"
  },
  "ConfigMap/mock-smtp/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "mock-smtp"
  },
  "ConfigMap/kernel/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "kernel"
  },
  "ConfigMap/kernel/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "kernel"
  },
  "ConfigMap/kernel/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "kernel"
  },
  "ConfigMap/masterdata-loader/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "masterdata-loader"
  },
  "ConfigMap/masterdata-loader/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "masterdata-loader"
  },
  "ConfigMap/masterdata-loader/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "masterdata-loader"
  },
  "ConfigMap/biosdk/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "biosdk"
  },
  "ConfigMap/biosdk/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "biosdk"
  },
  "ConfigMap/biosdk/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "biosdk"
  },
  "ConfigMap/packetmanager/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "packetmanager"
  },
  "ConfigMap/packetmanager/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "packetmanager"
  },
  "ConfigMap/packetmanager/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "packetmanager"
  },
  "ConfigMap/datashare/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "datashare"
  },
  "ConfigMap/datashare/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "datashare"
  },
  "ConfigMap/datashare/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "datashare"
  },
  "ConfigMap/abis/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "abis"
  },
  "ConfigMap/abis/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "abis"
  },
  "ConfigMap/abis/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "abis"
  },
  "ConfigMap/digitalcard/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "digitalcard"
  },
  "ConfigMap/digitalcard/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "digitalcard"
  },
  "ConfigMap/digitalcard/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "digitalcard"
  },
  "ConfigMap/admin/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "admin"
  },
  "ConfigMap/admin/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "admin"
  },
  "ConfigMap/admin/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "admin"
  },
  "ConfigMap/prereg/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "prereg"
  },
  "ConfigMap/prereg/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "prereg"
  },
  "ConfigMap/prereg/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "prereg"
  },
  "ConfigMap/ida/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "ida"
  },
  "ConfigMap/ida/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "ida"
  },
  "ConfigMap/ida/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "ida"
  },
  "ConfigMap/idrepo/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "idrepo"
  },
  "ConfigMap/idrepo/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "idrepo"
  },
  "ConfigMap/idrepo/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "idrepo"
  },
  "ConfigMap/pms/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "pms"
  },
  "ConfigMap/pms/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "pms"
  },
  "ConfigMap/pms/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "pms"
  },
  "ConfigMap/print/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "print"
  },
  "ConfigMap/print/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "print"
  },
  "ConfigMap/print/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "print"
  },
  "ConfigMap/regproc/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "regproc"
  },
  "ConfigMap/regproc/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "regproc"
  },
  "ConfigMap/regproc/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "regproc"
  },
  "ConfigMap/keymanager/softhsm-kernel-share": {
    "kind": "ConfigMap",
    "name": "softhsm-kernel-share",
    "source": "softhsm",
    "target": "keymanager"
  },
  "ConfigMap/ida/softhsm-ida-share": {
    "kind": "ConfigMap",
    "name": "softhsm-ida-share",
    "source": "softhsm",
    "target": "ida"
  },
  "ConfigMap/regclient/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "regclient"
  },
  "ConfigMap/mosip-file-server/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "mosip-file-server"
  },
  "Secret/masterdata-loader/db-common-secrets": {
    "kind": "Secret",
    "name": "db-common-secrets",
    "source": "postgres",
    "target": "masterdata-loader"
  },
  "Secret/mosip-file-server/keycloak-client-secrets": {
    "kind": "Secret",
    "name": "keycloak-client-secrets",
    "source": "keycloak",
    "target": "mosip-file-server"
  }
}
JSON
  )
  depends_on = [module.artifactory]
}

resource "kubernetes_manifest" "routing" {
  for_each   = local.routing
  manifest   = merge(each.value, { metadata = merge(each.value.metadata, { labels = local.labels }) })
  depends_on = [module.common_copies]
}

module "captcha" {
  source            = "../mosip-release"
  release           = "captcha"
  namespace         = "captcha"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["captcha"]
  input_path        = var.inputs["captcha"].path
  input_sha256      = var.inputs["captcha"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [kubernetes_manifest.routing]
}

module "mock_abis" {
  source            = "../mosip-release"
  release           = "mock-abis"
  namespace         = "abis"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["mock-abis"]
  input_path        = var.inputs["mock-abis"].path
  input_sha256      = var.inputs["mock-abis"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.captcha]
}

module "mock_mv" {
  source            = "../mosip-release"
  release           = "mock-mv"
  namespace         = "abis"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["mock-mv"]
  input_path        = var.inputs["mock-mv"].path
  input_sha256      = var.inputs["mock-mv"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.mock_abis]
}

module "kernel_keygen" {
  source            = "../mosip-release"
  release           = "kernel-keygen"
  namespace         = "keymanager"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["kernel-keygen"]
  input_path        = var.inputs["kernel-keygen"].path
  input_sha256      = var.inputs["kernel-keygen"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.mock_mv]
}

# keymanager waits for the kernel-keygen Job itself: a first install does not.
module "wait_kernel_keygen" {
  source         = "../job-gate"
  environment_id = var.environment_id
  namespace      = "keymanager"
  job            = "kernel-keygen"
  lock_path      = var.lock_path
  depends_on     = [module.kernel_keygen]
}

module "keymanager" {
  source            = "../mosip-release"
  release           = "keymanager"
  namespace         = "keymanager"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["keymanager"]
  input_path        = var.inputs["keymanager"].path
  input_sha256      = var.inputs["keymanager"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.wait_kernel_keygen]
}

module "websub_consolidator" {
  source            = "../mosip-release"
  release           = "websub-consolidator"
  namespace         = "websub"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["websub-consolidator"]
  input_path        = var.inputs["websub-consolidator"].path
  input_sha256      = var.inputs["websub-consolidator"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.keymanager]
}

module "websub" {
  source            = "../mosip-release"
  release           = "websub"
  namespace         = "websub"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["websub"]
  input_path        = var.inputs["websub"].path
  input_sha256      = var.inputs["websub"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.websub_consolidator]
}

module "mock_smtp" {
  source            = "../mosip-release"
  release           = "mock-smtp"
  namespace         = "mock-smtp"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["mock-smtp"]
  input_path        = var.inputs["mock-smtp"].path
  input_sha256      = var.inputs["mock-smtp"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.websub]
}

module "masterdata_loader" {
  source            = "../mosip-release"
  release           = "masterdata-loader"
  namespace         = "masterdata-loader"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["masterdata-loader"]
  input_path        = var.inputs["masterdata-loader"].path
  input_sha256      = var.inputs["masterdata-loader"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.mock_smtp]
}

module "authmanager" {
  source            = "../mosip-release"
  release           = "authmanager"
  namespace         = "kernel"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["authmanager"]
  input_path        = var.inputs["authmanager"].path
  input_sha256      = var.inputs["authmanager"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.masterdata_loader]
}

module "auditmanager" {
  source            = "../mosip-release"
  release           = "auditmanager"
  namespace         = "kernel"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["auditmanager"]
  input_path        = var.inputs["auditmanager"].path
  input_sha256      = var.inputs["auditmanager"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.authmanager]
}

module "idgenerator" {
  source            = "../mosip-release"
  release           = "idgenerator"
  namespace         = "kernel"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["idgenerator"]
  input_path        = var.inputs["idgenerator"].path
  input_sha256      = var.inputs["idgenerator"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.auditmanager]
}

module "masterdata" {
  source            = "../mosip-release"
  release           = "masterdata"
  namespace         = "kernel"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["masterdata"]
  input_path        = var.inputs["masterdata"].path
  input_sha256      = var.inputs["masterdata"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.idgenerator]
}

module "otpmanager" {
  source            = "../mosip-release"
  release           = "otpmanager"
  namespace         = "kernel"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["otpmanager"]
  input_path        = var.inputs["otpmanager"].path
  input_sha256      = var.inputs["otpmanager"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.masterdata]
}

module "pridgenerator" {
  source            = "../mosip-release"
  release           = "pridgenerator"
  namespace         = "kernel"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["pridgenerator"]
  input_path        = var.inputs["pridgenerator"].path
  input_sha256      = var.inputs["pridgenerator"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.otpmanager]
}

module "ridgenerator" {
  source            = "../mosip-release"
  release           = "ridgenerator"
  namespace         = "kernel"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["ridgenerator"]
  input_path        = var.inputs["ridgenerator"].path
  input_sha256      = var.inputs["ridgenerator"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.pridgenerator]
}

module "syncdata" {
  source            = "../mosip-release"
  release           = "syncdata"
  namespace         = "kernel"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["syncdata"]
  input_path        = var.inputs["syncdata"].path
  input_sha256      = var.inputs["syncdata"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.ridgenerator]
}

module "notifier" {
  source            = "../mosip-release"
  release           = "notifier"
  namespace         = "kernel"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["notifier"]
  input_path        = var.inputs["notifier"].path
  input_sha256      = var.inputs["notifier"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.syncdata]
}

module "biosdk_service" {
  source            = "../mosip-release"
  release           = "biosdk-service"
  namespace         = "biosdk"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["biosdk-service"]
  input_path        = var.inputs["biosdk-service"].path
  input_sha256      = var.inputs["biosdk-service"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.notifier]
}

module "packetmanager" {
  source            = "../mosip-release"
  release           = "packetmanager"
  namespace         = "packetmanager"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["packetmanager"]
  input_path        = var.inputs["packetmanager"].path
  input_sha256      = var.inputs["packetmanager"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.biosdk_service]
}

module "datashare" {
  source            = "../mosip-release"
  release           = "datashare"
  namespace         = "datashare"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["datashare"]
  input_path        = var.inputs["datashare"].path
  input_sha256      = var.inputs["datashare"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.packetmanager]
}

module "prereg_gateway" {
  source            = "../mosip-release"
  release           = "prereg-gateway"
  namespace         = "prereg"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["prereg-gateway"]
  input_path        = var.inputs["prereg-gateway"].path
  input_sha256      = var.inputs["prereg-gateway"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.datashare]
}

module "prereg_application" {
  source            = "../mosip-release"
  release           = "prereg-application"
  namespace         = "prereg"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["prereg-application"]
  input_path        = var.inputs["prereg-application"].path
  input_sha256      = var.inputs["prereg-application"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.prereg_gateway]
}

module "prereg_booking" {
  source            = "../mosip-release"
  release           = "prereg-booking"
  namespace         = "prereg"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["prereg-booking"]
  input_path        = var.inputs["prereg-booking"].path
  input_sha256      = var.inputs["prereg-booking"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.prereg_application]
}

module "prereg_datasync" {
  source            = "../mosip-release"
  release           = "prereg-datasync"
  namespace         = "prereg"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["prereg-datasync"]
  input_path        = var.inputs["prereg-datasync"].path
  input_sha256      = var.inputs["prereg-datasync"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.prereg_booking]
}

module "prereg_batchjob" {
  source            = "../mosip-release"
  release           = "prereg-batchjob"
  namespace         = "prereg"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["prereg-batchjob"]
  input_path        = var.inputs["prereg-batchjob"].path
  input_sha256      = var.inputs["prereg-batchjob"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.prereg_datasync]
}

module "prereg_ui" {
  source            = "../mosip-release"
  release           = "prereg-ui"
  namespace         = "prereg"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["prereg-ui"]
  input_path        = var.inputs["prereg-ui"].path
  input_sha256      = var.inputs["prereg-ui"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.prereg_batchjob]
}

module "idrepo_saltgen" {
  source            = "../mosip-release"
  release           = "idrepo-saltgen"
  namespace         = "idrepo"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["idrepo-saltgen"]
  input_path        = var.inputs["idrepo-saltgen"].path
  input_sha256      = var.inputs["idrepo-saltgen"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.prereg_ui]
}

# pms-partner waits for the idrepo-saltgen Job itself: a first install does not.
module "wait_idrepo_saltgen" {
  source         = "../job-gate"
  environment_id = var.environment_id
  namespace      = "idrepo"
  job            = "idrepo-saltgen"
  lock_path      = var.lock_path
  depends_on     = [module.idrepo_saltgen]
}

module "pms_partner" {
  source            = "../mosip-release"
  release           = "pms-partner"
  namespace         = "pms"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["pms-partner"]
  input_path        = var.inputs["pms-partner"].path
  input_sha256      = var.inputs["pms-partner"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.wait_idrepo_saltgen]
}

module "pms_policy" {
  source            = "../mosip-release"
  release           = "pms-policy"
  namespace         = "pms"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["pms-policy"]
  input_path        = var.inputs["pms-policy"].path
  input_sha256      = var.inputs["pms-policy"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.pms_partner]
}

module "pmp_revamp_ui" {
  source            = "../mosip-release"
  release           = "pmp-revamp-ui"
  namespace         = "pms"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["pmp-revamp-ui"]
  input_path        = var.inputs["pmp-revamp-ui"].path
  input_sha256      = var.inputs["pmp-revamp-ui"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.pms_policy]
}

module "regproc_salt" {
  source            = "../mosip-release"
  release           = "regproc-salt"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-salt"]
  input_path        = var.inputs["regproc-salt"].path
  input_sha256      = var.inputs["regproc-salt"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.pmp_revamp_ui]
}

# regproc-workflow needs the salts (upstream wait-for-regprocjob.sh); the gate sits directly after the Job's release.
module "wait_regproc_salt" {
  source         = "../job-gate"
  environment_id = var.environment_id
  namespace      = "regproc"
  job            = "regproc-salt"
  lock_path      = var.lock_path
  depends_on     = [module.regproc_salt]
}

module "admin_hotlist" {
  source            = "../mosip-release"
  release           = "admin-hotlist"
  namespace         = "admin"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["admin-hotlist"]
  input_path        = var.inputs["admin-hotlist"].path
  input_sha256      = var.inputs["admin-hotlist"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.wait_regproc_salt]
}

module "admin_service" {
  source            = "../mosip-release"
  release           = "admin-service"
  namespace         = "admin"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["admin-service"]
  input_path        = var.inputs["admin-service"].path
  input_sha256      = var.inputs["admin-service"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.admin_hotlist]
}

module "admin_ui" {
  source            = "../mosip-release"
  release           = "admin-ui"
  namespace         = "admin"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["admin-ui"]
  input_path        = var.inputs["admin-ui"].path
  input_sha256      = var.inputs["admin-ui"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.admin_service]
}

module "ida_keygen" {
  source            = "../mosip-release"
  release           = "ida-keygen"
  namespace         = "ida"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["ida-keygen"]
  input_path        = var.inputs["ida-keygen"].path
  input_sha256      = var.inputs["ida-keygen"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.admin_ui]
}

# credential waits for the ida-keygen Job itself: a first install does not.
module "wait_ida_keygen" {
  source         = "../job-gate"
  environment_id = var.environment_id
  namespace      = "ida"
  job            = "ida-keygen"
  lock_path      = var.lock_path
  depends_on     = [module.ida_keygen]
}

module "credential" {
  source            = "../mosip-release"
  release           = "credential"
  namespace         = "idrepo"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["credential"]
  input_path        = var.inputs["credential"].path
  input_sha256      = var.inputs["credential"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.wait_ida_keygen]
}

module "regproc_workflow" {
  source            = "../mosip-release"
  release           = "regproc-workflow"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-workflow"]
  input_path        = var.inputs["regproc-workflow"].path
  input_sha256      = var.inputs["regproc-workflow"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.credential]
}

module "ida_auth" {
  source            = "../mosip-release"
  release           = "ida-auth"
  namespace         = "ida"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["ida-auth"]
  input_path        = var.inputs["ida-auth"].path
  input_sha256      = var.inputs["ida-auth"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_workflow]
}

module "credentialrequest" {
  source            = "../mosip-release"
  release           = "credentialrequest"
  namespace         = "idrepo"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["credentialrequest"]
  input_path        = var.inputs["credentialrequest"].path
  input_sha256      = var.inputs["credentialrequest"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.ida_auth]
}

module "identity" {
  source            = "../mosip-release"
  release           = "identity"
  namespace         = "idrepo"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["identity"]
  input_path        = var.inputs["identity"].path
  input_sha256      = var.inputs["identity"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.credentialrequest]
}

module "regproc_status" {
  source            = "../mosip-release"
  release           = "regproc-status"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-status"]
  input_path        = var.inputs["regproc-status"].path
  input_sha256      = var.inputs["regproc-status"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.identity]
}

module "regproc_camel" {
  source            = "../mosip-release"
  release           = "regproc-camel"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-camel"]
  input_path        = var.inputs["regproc-camel"].path
  input_sha256      = var.inputs["regproc-camel"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_status]
}

module "regproc_pktserver" {
  source            = "../mosip-release"
  release           = "regproc-pktserver"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-pktserver"]
  input_path        = var.inputs["regproc-pktserver"].path
  input_sha256      = var.inputs["regproc-pktserver"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_group1]
}

module "regproc_group1" {
  source            = "../mosip-release"
  release           = "regproc-group1"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-group1"]
  input_path        = var.inputs["regproc-group1"].path
  input_sha256      = var.inputs["regproc-group1"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_camel]
}

module "ida_internal" {
  source            = "../mosip-release"
  release           = "ida-internal"
  namespace         = "ida"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["ida-internal"]
  input_path        = var.inputs["ida-internal"].path
  input_sha256      = var.inputs["ida-internal"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_pktserver]
}

module "vid" {
  source            = "../mosip-release"
  release           = "vid"
  namespace         = "idrepo"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["vid"]
  input_path        = var.inputs["vid"].path
  input_sha256      = var.inputs["vid"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.ida_internal]
}

module "regproc_group2" {
  source            = "../mosip-release"
  release           = "regproc-group2"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-group2"]
  input_path        = var.inputs["regproc-group2"].path
  input_sha256      = var.inputs["regproc-group2"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.vid]
}

module "regproc_group3" {
  source            = "../mosip-release"
  release           = "regproc-group3"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-group3"]
  input_path        = var.inputs["regproc-group3"].path
  input_sha256      = var.inputs["regproc-group3"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_group2]
}

module "regproc_group4" {
  source            = "../mosip-release"
  release           = "regproc-group4"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-group4"]
  input_path        = var.inputs["regproc-group4"].path
  input_sha256      = var.inputs["regproc-group4"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_group3]
}

module "regproc_group5" {
  source            = "../mosip-release"
  release           = "regproc-group5"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-group5"]
  input_path        = var.inputs["regproc-group5"].path
  input_sha256      = var.inputs["regproc-group5"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_group4]
}

module "regproc_group6" {
  source            = "../mosip-release"
  release           = "regproc-group6"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-group6"]
  input_path        = var.inputs["regproc-group6"].path
  input_sha256      = var.inputs["regproc-group6"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_group5]
}

module "regproc_group7" {
  source            = "../mosip-release"
  release           = "regproc-group7"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-group7"]
  input_path        = var.inputs["regproc-group7"].path
  input_sha256      = var.inputs["regproc-group7"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_group6]
}

module "regproc_trans" {
  source            = "../mosip-release"
  release           = "regproc-trans"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-trans"]
  input_path        = var.inputs["regproc-trans"].path
  input_sha256      = var.inputs["regproc-trans"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_group7]
}

module "regproc_notifier" {
  source            = "../mosip-release"
  release           = "regproc-notifier"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-notifier"]
  input_path        = var.inputs["regproc-notifier"].path
  input_sha256      = var.inputs["regproc-notifier"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_trans]
}

module "regproc_reprocess" {
  source            = "../mosip-release"
  release           = "regproc-reprocess"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-reprocess"]
  input_path        = var.inputs["regproc-reprocess"].path
  input_sha256      = var.inputs["regproc-reprocess"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_notifier]
}

module "regproc_landingzone" {
  source            = "../mosip-release"
  release           = "regproc-landingzone"
  namespace         = "regproc"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regproc-landingzone"]
  input_path        = var.inputs["regproc-landingzone"].path
  input_sha256      = var.inputs["regproc-landingzone"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_reprocess]
}

module "ida_otp" {
  source            = "../mosip-release"
  release           = "ida-otp"
  namespace         = "ida"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["ida-otp"]
  input_path        = var.inputs["ida-otp"].path
  input_sha256      = var.inputs["ida-otp"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.regproc_landingzone]
}

module "print_service" {
  source            = "../mosip-release"
  release           = "print-service"
  namespace         = "print"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["print-service"]
  input_path        = var.inputs["print-service"].path
  input_sha256      = var.inputs["print-service"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.ida_otp]
}

module "digitalcard" {
  source            = "../mosip-release"
  release           = "digitalcard"
  namespace         = "digitalcard"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["digitalcard"]
  input_path        = var.inputs["digitalcard"].path
  input_sha256      = var.inputs["digitalcard"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.print_service]
}

module "resident_copies" {
  source         = "../mosip-copy"
  environment_id = var.environment_id
  copies = jsondecode(<<-JSON
{
  "ConfigMap/resident/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "resident"
  },
  "ConfigMap/resident/artifactory-share": {
    "kind": "ConfigMap",
    "name": "artifactory-share",
    "source": "artifactory",
    "target": "resident"
  },
  "ConfigMap/resident/config-server-share": {
    "kind": "ConfigMap",
    "name": "config-server-share",
    "source": "config-server",
    "target": "resident"
  },
  "Secret/resident/keycloak-client-secrets": {
    "kind": "Secret",
    "name": "keycloak-client-secrets",
    "source": "keycloak",
    "target": "resident"
  }
}
JSON
  )
  depends_on = [module.digitalcard]
}

module "resident" {
  source            = "../mosip-release"
  release           = "resident"
  namespace         = "resident"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["resident"]
  input_path        = var.inputs["resident"].path
  input_sha256      = var.inputs["resident"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.resident_copies]
}

module "resident_ui" {
  source            = "../mosip-release"
  release           = "resident-ui"
  namespace         = "resident"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["resident-ui"]
  input_path        = var.inputs["resident-ui"].path
  input_sha256      = var.inputs["resident-ui"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.resident]
}

module "onboarder_copies" {
  source         = "../mosip-copy"
  environment_id = var.environment_id
  copies = jsondecode(<<-JSON
{
  "ConfigMap/onboarder/global": {
    "kind": "ConfigMap",
    "name": "global",
    "source": "default",
    "target": "onboarder"
  },
  "ConfigMap/onboarder/keycloak-env-vars": {
    "kind": "ConfigMap",
    "name": "keycloak-env-vars",
    "source": "keycloak",
    "target": "onboarder"
  },
  "ConfigMap/onboarder/keycloak-host": {
    "kind": "ConfigMap",
    "name": "keycloak-host",
    "source": "keycloak",
    "target": "onboarder"
  },
  "Secret/onboarder/s3": {
    "kind": "Secret",
    "name": "s3",
    "source": "s3",
    "target": "onboarder"
  },
  "Secret/onboarder/keycloak": {
    "kind": "Secret",
    "name": "keycloak",
    "source": "keycloak",
    "target": "onboarder"
  },
  "Secret/onboarder/keycloak-client-secrets": {
    "kind": "Secret",
    "name": "keycloak-client-secrets",
    "source": "keycloak",
    "target": "onboarder"
  }
}
JSON
  )
  depends_on = [module.resident_ui]
}

module "partner_onboarder" {
  source            = "../mosip-release"
  release           = "partner-onboarder"
  namespace         = "onboarder"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["partner-onboarder"]
  input_path        = var.inputs["partner-onboarder"].path
  input_sha256      = var.inputs["partner-onboarder"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.onboarder_copies]
}

# mosip-file-server waits for the partner-onboarder-ida Job itself: a first install does not.
module "wait_partner_onboarder" {
  source         = "../job-gate"
  environment_id = var.environment_id
  namespace      = "onboarder"
  job            = "partner-onboarder-ida"
  lock_path      = var.lock_path
  depends_on     = [module.partner_onboarder]
}

module "mosip_file_server" {
  source            = "../mosip-release"
  release           = "mosip-file-server"
  namespace         = "mosip-file-server"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["mosip-file-server"]
  input_path        = var.inputs["mosip-file-server"].path
  input_sha256      = var.inputs["mosip-file-server"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.wait_partner_onboarder]
}

module "regclient" {
  source            = "../mosip-release"
  release           = "regclient"
  namespace         = "regclient"
  environment_id    = var.environment_id
  chart_path        = var.chart_paths["regclient"]
  input_path        = var.inputs["regclient"].path
  input_sha256      = var.inputs["regclient"].sha256
  lock_path         = var.lock_path
  postrenderer_path = var.postrenderer_path
  depends_on        = [module.mosip_file_server]
}

output "handoff" {
  value = { releases = 67, retained_secret_owners = 1, runtime_accepted = false, actions_enabled = false }
}

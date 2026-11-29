# Offline plan with mock providers for the hackathon profile: proves its tiers.json drives the tier, gate and
# copy blocks. Needs the locked chart cache under private/upstream-artifacts.
# Fixture inputs hold placeholder values only.
mock_provider "helm" {}
mock_provider "kubernetes" {}

variables {
  # A selection-profile environment declared in sandbox-kit.config.json (D6).
  environment_id    = "hackathon-small"
  profile           = "hackathon"
  kubeconfig_path   = "offline-main.kubeconfig"
  kubectl_path      = "offline-kubectl"
  plan_path         = "../../profiles/hackathon/tiers.json"
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
  chart_paths = { for pair in flatten([for chart in jsondecode(file("../../../upstream-lock.json")).charts : [
    for use in chart.uses : { release = use.release, path = "../../../private/upstream-artifacts/${chart.cache_filename}" } if use.layer == "mosip"
  ]]) : pair.release => pair.path }
  inputs = merge(
    { for name in keys(merge(values(jsondecode(file("../../profiles/hackathon/tiers.json")).tiers)...)) : name => {
    path = "test-fixtures/release-input.json", sha256 = filesha256("test-fixtures/release-input.json") } },
    { "conf-secrets" = { path = "test-fixtures/conf-secrets.json", sha256 = filesha256("test-fixtures/conf-secrets.json") } }
  )
}

run "tiers_follow_the_generated_plan" {
  command = plan

  assert {
    condition     = output.handoff.releases == 25 && output.handoff.tiers == 8
    error_message = "The module must install the 25 selected releases in 8 tiers."
  }
  assert {
    condition     = toset(output.handoff.gated_jobs) == toset(["ida-keygen", "idrepo-saltgen", "kernel-keygen", "partner-onboarder-ida"])
    error_message = "Keygen, salt and onboarder Jobs must gate their consumers."
  }
  assert {
    condition     = toset(keys(module.tier_01)) == toset(["artifactory", "config-server"]) && toset(keys(module.tier_03)) == toset(["keymanager", "websub-consolidator"])
    error_message = "Keymanager must start in a later tier than kernel-keygen."
  }
  assert {
    condition     = toset(keys(data.kubernetes_resource.gate_after_02)) == toset(["kernel-keygen"]) && toset(keys(data.kubernetes_resource.gate_after_05)) == toset(["ida-keygen", "idrepo-saltgen"])
    error_message = "Gates must sit directly after the tiers holding their Jobs."
  }
  assert {
    condition     = length(module.tier_09) == 0 && length(module.tier_10) == 0
    error_message = "Unused tier blocks stay empty."
  }
  assert {
    condition     = toset(keys(kubernetes_namespace_v1.application)) == toset(["artifactory", "biosdk", "conf-secrets", "config-server", "datashare", "ida", "idrepo", "kernel", "keymanager", "masterdata-loader", "mosip-file-server", "onboarder", "pms", "websub"])
    error_message = "Only the selected namespaces are created."
  }
  assert {
    condition     = toset(keys(kubernetes_manifest.routing)) == toset(["keymanager/idle-timeout-inbound-filter"])
    error_message = "Only routing objects for kept namespaces are applied."
  }
}

run "otp_group_state_uses_its_own_plan" {
  command = plan
  variables {
    plan_path = "../../profiles/hackathon/tiers.otp.json"
    inputs = merge(
      { for name in keys(merge(values(jsondecode(file("../../profiles/hackathon/tiers.otp.json")).tiers)...)) : name => {
      path = "test-fixtures/release-input.json", sha256 = filesha256("test-fixtures/release-input.json") } },
      { "conf-secrets" = { path = "test-fixtures/conf-secrets.json", sha256 = filesha256("test-fixtures/conf-secrets.json") } }
    )
  }

  assert {
    condition     = output.handoff.releases == 29 && output.handoff.tiers == 8
    error_message = "With the OTP group on (D1), the module installs 29 releases in 8 tiers."
  }
  assert {
    condition     = alltrue([for name in ["mock-smtp", "otpmanager", "notifier", "ida-otp"] : contains(keys(merge(module.tier_04, module.tier_05, module.tier_06)), name)])
    error_message = "The OTP releases start after kernel-keygen and before the onboarder."
  }
  assert {
    condition     = toset(output.handoff.gated_jobs) == toset(["ida-keygen", "idrepo-saltgen", "kernel-keygen", "partner-onboarder-ida"])
    error_message = "The OTP group adds no initializer Job."
  }
}

run "otp_and_portals_group_state_applies_the_portal_namespaces_and_routing" {
  command = plan
  variables {
    plan_path = "../../profiles/hackathon/tiers.otp+portals.json"
    inputs = merge(
      { for name in keys(merge(values(jsondecode(file("../../profiles/hackathon/tiers.otp+portals.json")).tiers)...)) : name => {
      path = "test-fixtures/release-input.json", sha256 = filesha256("test-fixtures/release-input.json") } },
      { "conf-secrets" = { path = "test-fixtures/conf-secrets.json", sha256 = filesha256("test-fixtures/conf-secrets.json") } }
    )
  }

  assert {
    condition     = output.handoff.releases == 32
    error_message = "With the OTP and portals groups on, the module installs the 29 OTP-state releases plus admin-ui, prereg-ui and prereg-gateway."
  }
  assert {
    condition     = contains(keys(kubernetes_namespace_v1.application), "admin") && contains(keys(kubernetes_namespace_v1.application), "prereg")
    error_message = "The admin and prereg namespaces must be created (verify failed with 'namespaces admin not found' when they were not)."
  }
  assert {
    condition     = contains(keys(kubernetes_manifest.routing), "admin/admin-proxy") && contains(keys(kubernetes_manifest.routing), "prereg/local-rate-limit")
    error_message = "The portal routing objects must be applied."
  }
}

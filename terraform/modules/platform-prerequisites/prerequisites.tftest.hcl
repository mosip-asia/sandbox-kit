mock_provider "helm" {}
mock_provider "kubernetes" {}
variables {
  environment_id = "sandboxkit"
  domain         = "sandboxkit.sandbox.fixture.invalid"
  chart_paths = {
    "rancher-monitoring-crd" : "../../../private/upstream-artifacts/bb72c158797329d61cf13c09e5cb5735c057fbfa9838c931ffa5115f7ee5697b.tgz",
    "rancher-monitoring" : "../../../private/upstream-artifacts/6fbe9debce14729bbbdbdb0cc60f4c8bfa67708482610c10c8711d1b6acc2f01.tgz",
    "elasticsearch" : "../../../private/upstream-artifacts/b416c6e0deb1c465d80da73f092b47bbade8e6f7088c5e51b904ef750acbddea.tgz",
    "istio-addons-logging" : "../../../private/upstream-artifacts/7ca68d89b4da434aa445c385dd4068fa3426ab6acaae4a724e6832876763a971.tgz",
    "rancher-logging-crd" : "../../../private/upstream-artifacts/9d7c9c189622fc98163d0b0219885c253c726c71ddb9304536b7d4e6f45f6cd2.tgz",
    "rancher-logging" : "../../../private/upstream-artifacts/f6257292b188098363303dbcf146b0ace536cd4592f4e90058cb4dc5f78bcf79.tgz",
    "istio-operator" : "../../../private/upstream-artifacts/6392806a0c19acd7ffeb63e0721273461475e39fc94ddb5bea23796724d1af49.tgz"
  }
  inputs = {
    "mesh" : {
      "path" : "../../../private/2.8-platform-prerequisites/compiled/mesh.json",
      "sha256" : filesha256("../../../private/2.8-platform-prerequisites/compiled/mesh.json")
    },
    "httpbin" : {
      "path" : "../../../private/2.8-platform-prerequisites/compiled/httpbin.json",
      "sha256" : filesha256("../../../private/2.8-platform-prerequisites/compiled/httpbin.json")
    },
    "global" : {
      "path" : "../../../private/2.8-platform-prerequisites/compiled/global.json",
      "sha256" : filesha256("../../../private/2.8-platform-prerequisites/compiled/global.json")
    },
    "logging-init" : {
      "path" : "../../../private/2.8-platform-prerequisites/compiled/logging-init.json",
      "sha256" : filesha256("../../../private/2.8-platform-prerequisites/compiled/logging-init.json")
    },
    "rancher-monitoring-crd" : {
      "path" : "../../../private/2.8-platform-prerequisites/compiled/rancher-monitoring-crd.json",
      "sha256" : filesha256("../../../private/2.8-platform-prerequisites/compiled/rancher-monitoring-crd.json")
    },
    "rancher-monitoring" : {
      "path" : "../../../private/2.8-platform-prerequisites/compiled/rancher-monitoring.json",
      "sha256" : filesha256("../../../private/2.8-platform-prerequisites/compiled/rancher-monitoring.json")
    },
    "elasticsearch" : {
      "path" : "../../../private/2.8-platform-prerequisites/compiled/elasticsearch.json",
      "sha256" : filesha256("../../../private/2.8-platform-prerequisites/compiled/elasticsearch.json")
    },
    "istio-addons-logging" : {
      "path" : "../../../private/2.8-platform-prerequisites/compiled/istio-addons-logging.json",
      "sha256" : filesha256("../../../private/2.8-platform-prerequisites/compiled/istio-addons-logging.json")
    },
    "rancher-logging-crd" : {
      "path" : "../../../private/2.8-platform-prerequisites/compiled/rancher-logging-crd.json",
      "sha256" : filesha256("../../../private/2.8-platform-prerequisites/compiled/rancher-logging-crd.json")
    },
    "rancher-logging" : {
      "path" : "../../../private/2.8-platform-prerequisites/compiled/rancher-logging.json",
      "sha256" : filesha256("../../../private/2.8-platform-prerequisites/compiled/rancher-logging.json")
    }
  }
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
}

run "ordered_prerequisites_plan" { command = plan }

run "changed_global_input_denied" {
  command = plan
  variables {
    inputs = merge(var.inputs, { global = { path = var.inputs["global"].path, sha256 = "0000000000000000000000000000000000000000000000000000000000000000" } })
  }
  expect_failures = [kubernetes_config_map_v1.global]
}

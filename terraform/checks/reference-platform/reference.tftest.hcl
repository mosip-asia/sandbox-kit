mock_provider "helm" {}
mock_provider "kubernetes" {}
mock_provider "helm" { alias = "observation" }
mock_provider "kubernetes" { alias = "observation" }
variables {
  environment_id    = "sandboxkit"
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
  storage           = { chart_path = "../../../private/upstream-artifacts/b629c5fa9543223339952d9f7c478189c2e8f8695846f513b8d2a45ded7a5ac9.tgz", main_server = "10.20.1.10", observation_server = "10.20.2.10" }
  prerequisites = {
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
  }
  observation = {
    chart_paths = {
      "ingress-nginx" = "../../../private/upstream-artifacts/74f6590786bee20295bbe76f914514d9a111d7e9317acf13d26de482ae8abc1a.tgz"
      "rancher"       = "../../../private/upstream-artifacts/88f800c1174ba34c0027e6eab365a546ef409c8361670d244e8553a024fd23a2.tgz"
      "keycloak"      = "../../../private/upstream-artifacts/91371a789b6b42c7b9d550ee7f45cef2460ac8cedbb9e22725e83033e8ba65bc.tgz"
    }
    inputs = {
      "ingress-nginx" = { path = "../../../private/2.8-platform-prerequisites/observation/ingress-nginx-input.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/observation/ingress-nginx-input.json") }
      "rancher"       = { path = "../../../private/2.8-platform-prerequisites/observation/rancher-input.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/observation/rancher-input.json") }
      "keycloak"      = { path = "../../../private/2.8-platform-prerequisites/observation/keycloak-input.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/observation/keycloak-input.json") }
    }
  }
  external = {
    chart_paths = {
      "istio-addons-psql"  = "../../../private/upstream-artifacts/5f0d683ce949afdeef5083aa2f77ed965e09c9a69bf0f524134d10e450ca66ed.tgz"
      "postgres-init"      = "../../../private/upstream-artifacts/a25c426948a654fadca20988c6d591576bf8bd445d912f6239a8d9a727701a0f.tgz"
      "keycloak"           = "../../../private/upstream-artifacts/91371a789b6b42c7b9d550ee7f45cef2460ac8cedbb9e22725e83033e8ba65bc.tgz"
      "istio-addons-iam"   = "../../../private/upstream-artifacts/b8fde799db8ff41e17341bc8758f81b02ed98995a39312f59c7abb803a316029.tgz"
      "keycloak-init"      = "../../../private/upstream-artifacts/c264203069e4bc5892133cf981f22cd115bbcf23b7386766063cf7c4888985e1.tgz"
      "softhsm-kernel"     = "../../../private/upstream-artifacts/fa966099ba7ff7ae6d3fc0bcb80eef745b68766aafbb6315e33504ed990dec58.tgz"
      "softhsm-ida"        = "../../../private/upstream-artifacts/fa966099ba7ff7ae6d3fc0bcb80eef745b68766aafbb6315e33504ed990dec58.tgz"
      "minio"              = "../../../private/upstream-artifacts/79ee744274ac5359faa7eb849336a349ac760297d295b00232a66653201cb5b1.tgz"
      "istio-addons-minio" = "../../../private/upstream-artifacts/2311278205e2bb6152f4d990b9edfa412cf146840128674b021f81ad83c4609a.tgz"
      "clamav"             = "../../../private/upstream-artifacts/e6ed59e16a7a4579261846440b3f0e8673a6bcf6a7ccef25e3ce9be63bdc5d7f.tgz"
      "activemq"           = "../../../private/upstream-artifacts/a2183c78dd07bd13ea032a46325af934c2985ac616677d58caa1755cfb5fc63d.tgz"
      "kafka"              = "../../../private/upstream-artifacts/ef84f9f88664e8414b9816de15cf10818a4958bc90785483d1398f7011c8fad9.tgz"
      "kafka-ui"           = "../../../private/upstream-artifacts/f93022c057e2debbf3dc362e09dabaee85683565864d514e5ae32b9bc711833f.tgz"
      "istio-addons-kafka" = "../../../private/upstream-artifacts/634ee8fbe91cd38080c1a4c56636dfdfedf9858f11eca189437a437e86813c79.tgz"
      "landing-page"       = "../../../private/upstream-artifacts/508cd4d33f66fe2cbcbfa373f7e383e0c76a732355a0a1337a67b3e22f48e9c8.tgz"
    }
    inputs = {
      "istio-addons-psql"   = { path = "../../../private/2.8-platform-prerequisites/external-compiled/istio-addons-psql.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/istio-addons-psql.json") }
      "postgres-init"       = { path = "../../../private/2.8-platform-prerequisites/external-compiled/postgres-init.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/postgres-init.json") }
      "keycloak"            = { path = "../../../private/2.8-platform-prerequisites/external-compiled/keycloak.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/keycloak.json") }
      "istio-addons-iam"    = { path = "../../../private/2.8-platform-prerequisites/external-compiled/istio-addons-iam.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/istio-addons-iam.json") }
      "keycloak-init"       = { path = "../../../private/2.8-platform-prerequisites/external-compiled/keycloak-init.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/keycloak-init.json") }
      "softhsm-kernel"      = { path = "../../../private/2.8-platform-prerequisites/external-compiled/softhsm-kernel.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/softhsm-kernel.json") }
      "softhsm-ida"         = { path = "../../../private/2.8-platform-prerequisites/external-compiled/softhsm-ida.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/softhsm-ida.json") }
      "minio"               = { path = "../../../private/2.8-platform-prerequisites/external-compiled/minio.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/minio.json") }
      "istio-addons-minio"  = { path = "../../../private/2.8-platform-prerequisites/external-compiled/istio-addons-minio.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/istio-addons-minio.json") }
      "clamav"              = { path = "../../../private/2.8-platform-prerequisites/external-compiled/clamav.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/clamav.json") }
      "activemq"            = { path = "../../../private/2.8-platform-prerequisites/external-compiled/activemq.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/activemq.json") }
      "kafka"               = { path = "../../../private/2.8-platform-prerequisites/external-compiled/kafka.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/kafka.json") }
      "kafka-ui"            = { path = "../../../private/2.8-platform-prerequisites/external-compiled/kafka-ui.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/kafka-ui.json") }
      "istio-addons-kafka"  = { path = "../../../private/2.8-platform-prerequisites/external-compiled/istio-addons-kafka.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/istio-addons-kafka.json") }
      "landing-page"        = { path = "../../../private/2.8-platform-prerequisites/external-compiled/landing-page.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/landing-page.json") }
      "bootstrap"           = { path = "../../../private/2.8-platform-prerequisites/external-compiled/bootstrap.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/bootstrap.json") }
      "postgres-credential" = { path = "../../../private/2.8-platform-prerequisites/external-compiled/postgres-credential.json", sha256 = filesha256("../../../private/2.8-platform-prerequisites/external-compiled/postgres-credential.json") }
    }
  }
}
run "both_clusters_ordered_plan" {
  command = plan
  assert {
    condition     = length(output.handoff.main_storage_classes) == 2 && toset(output.handoff.observation_storage_classes) == toset(["nfs-csi"]) && !output.handoff.runtime_accepted
    error_message = "Both clusters need their own supported storage owners without claiming acceptance."
  }
}
run "shared_support_host_denied" {
  command = plan
  variables {
    storage = { chart_path = var.storage.chart_path, main_server = "10.20.1.10", observation_server = "10.20.1.10" }
  }
  expect_failures = [var.storage]
}

run "observation_before_runtime_cluster_id" {
  command = plan
  variables {
    stage         = "observation"
    prerequisites = { chart_paths = {}, inputs = {} }
    external      = { chart_paths = {}, inputs = {} }
  }
  assert {
    condition     = output.handoff.prerequisites == null && output.handoff.observation != null
    error_message = "OBS must plan without fake Rancher cluster IDs or future Main inputs."
  }
}

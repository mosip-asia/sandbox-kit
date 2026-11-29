mock_provider "helm" {}
mock_provider "kubernetes" {}
variables {
  environment_id    = "sandboxkit"
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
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
run "ordered_external_services_plan" {
  command = plan
  assert {
    condition     = kubernetes_secret_v1.postgres.metadata[0].name == "postgres-postgresql" && output.handoff.external_releases == 15 && !output.handoff.runtime_accepted
    error_message = "Schema credentials must exist and source plans must not claim runtime acceptance."
  }
}
run "changed_postgres_credential_denied" {
  command = plan
  variables {
    inputs = merge(var.inputs, { "postgres-credential" = { path = var.inputs["postgres-credential"].path, sha256 = "0000000000000000000000000000000000000000000000000000000000000000" } })
  }
  expect_failures = [kubernetes_secret_v1.postgres]
}

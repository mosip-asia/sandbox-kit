mock_provider "helm" {}
mock_provider "kubernetes" {}

variables {
  chart_path        = "../../../private/upstream-artifacts/b629c5fa9543223339952d9f7c478189c2e8f8695846f513b8d2a45ded7a5ac9.tgz"
  lock_path         = "../../../upstream-lock.json"
  postrenderer_path = "../../../scripts/operations/pin_manifest_images.py"
  server            = "10.0.3.10"
  domain            = "sandboxkit.sandbox.fixture.invalid"
}

run "one_driver_two_owned_classes" {
  command = plan
  assert {
    condition     = helm_release.nfs.version == "v4.7.0" && length(kubernetes_storage_class_v1.nfs) == 2
    error_message = "Install exactly the locked CSI driver and the two audited storage classes."
  }
  assert {
    condition     = !jsondecode(helm_release.nfs.values[0]).controller.runOnControlPlane
    error_message = "The chart's empty-valued control-plane selector excludes the RKE2 node."
  }
  assert {
    condition     = alltrue([for sc in kubernetes_storage_class_v1.nfs : sc.reclaim_policy == "Retain" && sc.parameters.onDelete == "retain" && sc.parameters.server == var.server && contains(sc.mount_options, "nfsvers=4.1")])
    error_message = "The foundation test must retain data, use NFS 4.1 and target the selected support host."
  }
  assert {
    condition     = kubernetes_storage_class_v1.nfs["nfs-csi"].parameters.share == "/srv/nfs/mosip/${var.domain}" && kubernetes_storage_class_v1.nfs["nfs-csi-activemq"].parameters.share == "/srv/activemq"
    error_message = "General NFS and broker storage must remain separate exports; PostgreSQL is external."
  }
}

run "changed_chart_denied" {
  command = plan
  variables { chart_path = "../../../terraform/os-package-lock.json" }
  expect_failures = [helm_release.nfs]
}

run "observability_owns_only_its_nfs_export" {
  command = plan
  variables {
    include_activemq = false
    environment_id   = "sandboxkit"
  }
  assert {
    condition     = length(kubernetes_storage_class_v1.nfs) == 1 && kubernetes_storage_class_v1.nfs["nfs-csi"].metadata[0].labels["sandbox-kit-environment"] == "sandboxkit-sandbox-kit"
    error_message = "OBS storage must be owned and must not expose an absent ActiveMQ export."
  }
}

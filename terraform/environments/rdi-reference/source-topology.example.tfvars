# Source-topology illustration only. Not an approved deployment or SIZE preset.
# DNS, instance availability, disk retention and runner topology require review before use.
configuration = {
  environment_id = "reference-example"
  shared_base_id = "kit-example"
  profile        = "rdi-reference"
  dns_suffix     = "sandbox.example.invalid"
  tags           = { Purpose = "source-topology-preview" }
  environment_vms = {
    main-control   = { count = 3, roles = ["control-plane", "etcd", "worker"], instance_type = "t3a.2xlarge", root_disk_gib = 64, data_disks = {} }
    main-etcd      = { count = 3, roles = ["etcd", "worker"], instance_type = "t3a.2xlarge", root_disk_gib = 64, data_disks = {} }
    main-worker    = { count = 2, roles = ["worker"], instance_type = "t3a.2xlarge", root_disk_gib = 64, data_disks = {} }
    main-support   = { count = 1, roles = ["nginx", "nfs", "postgresql", "activemq-storage"], instance_type = "t3a.2xlarge", root_disk_gib = 24, data_disks = { nfs = { size_gib = 300, type = "gp3", encrypted = true, retain_on_pause = true }, postgres = { size_gib = 200, type = "gp3", encrypted = true, retain_on_pause = true }, activemq = { size_gib = 30, type = "gp3", encrypted = true, retain_on_pause = true } } }
    observ-control = { count = 1, roles = ["observ-control-plane", "observ-etcd", "observ-worker"], instance_type = "t3a.2xlarge", root_disk_gib = 32, data_disks = {} }
    observ-support = { count = 1, roles = ["observ-nginx", "observ-nfs"], instance_type = "t3a.large", root_disk_gib = 24, data_disks = { nfs = { size_gib = 64, type = "gp3", encrypted = true, retain_on_pause = true } } }
  }
  # Shared access/runner topology is not yet confirmed. Do not interpret zero as no requirement.
  shared_vms                = {}
  shared_inventory_complete = false
  # Empty until chart-specific paths/resources are audited and rendered against the locked packages.
  workload_settings = {}
}

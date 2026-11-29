# Structural plans only. These are not SIZE presets or capacity claims.
mock_provider "aws" {}

variables {
  environment_id = "fixture"
  ami_id         = "ami-0123456789abcdef0"
  key_name       = "fixture-key-not-for-deployment"
  groups = {
    main = {
      count = 1, roles = ["control-plane", "etcd", "worker"], instance_type = "t3a.large", root_disk_gib = 64, data_disks = {}
    }
    support = {
      count = 1, roles = ["nginx", "nfs", "postgresql", "activemq-storage"], instance_type = "t3a.large", root_disk_gib = 64
      data_disks = {
        nfs      = { size_gib = 100, type = "gp3", encrypted = true, retain_on_pause = true }
        postgres = { size_gib = 50, type = "gp3", encrypted = true, retain_on_pause = true }
        activemq = { size_gib = 30, type = "gp3", encrypted = true, retain_on_pause = true }
      }
    }
    obs = {
      count = 1, roles = ["observ-control-plane", "observ-etcd", "observ-worker"], instance_type = "t3a.large", root_disk_gib = 32, data_disks = {}
    }
    obs-support = {
      count      = 1, roles = ["observ-nginx", "observ-nfs"], instance_type = "t3a.large", root_disk_gib = 32
      data_disks = { nfs = { size_gib = 64, type = "gp3", encrypted = true, retain_on_pause = true } }
    }
  }
  placement = {
    main        = { subnet_id = "subnet-00000000000000001", availability_zone = "ap-south-1a", security_group_ids = ["sg-00000000000000001"], public_ipv4 = false }
    support     = { subnet_id = "subnet-00000000000000002", availability_zone = "ap-south-1a", security_group_ids = ["sg-00000000000000002"], public_ipv4 = true }
    obs         = { subnet_id = "subnet-00000000000000001", availability_zone = "ap-south-1a", security_group_ids = ["sg-00000000000000001"], public_ipv4 = false }
    obs-support = { subnet_id = "subnet-00000000000000001", availability_zone = "ap-south-1a", security_group_ids = ["sg-00000000000000001"], public_ipv4 = false }
  }
}

run "four_host_plan" {
  command = plan
  assert {
    condition     = length(aws_instance.host) == 4 && length(aws_ebs_volume.data) == 4 && length(aws_volume_attachment.data) == 4
    error_message = "Every Main/OBS/support VM and separate data disk must appear once."
  }
  assert {
    condition     = aws_ebs_volume.data["fixture-support-1/postgres"].size == 50 && aws_ebs_volume.data["fixture-support-1/nfs"].size == 100
    error_message = "PostgreSQL and NFS must retain separate disk owners and configured sizes."
  }
  assert {
    condition     = alltrue([for host in aws_instance.host : one(host.root_block_device).encrypted && one(host.metadata_options).http_tokens == "required"])
    error_message = "Every root must be encrypted and require IMDSv2."
  }
}

run "second_compute_plan" {
  command = plan
  variables {
    groups = {
      main = { count = 3, roles = ["control-plane", "etcd", "worker"], instance_type = "t3a.xlarge", root_disk_gib = 96, data_disks = {} }
      support = {
        count = 1, roles = ["nginx", "nfs", "postgresql", "activemq-storage"], instance_type = "t3a.large", root_disk_gib = 64
        data_disks = {
          nfs      = { size_gib = 100, type = "gp3", encrypted = true, retain_on_pause = true }
          postgres = { size_gib = 50, type = "gp3", encrypted = true, retain_on_pause = true }
          activemq = { size_gib = 30, type = "gp3", encrypted = true, retain_on_pause = true }
        }
      }
      obs = { count = 1, roles = ["observ-control-plane", "observ-etcd", "observ-worker"], instance_type = "t3a.large", root_disk_gib = 32, data_disks = {} }
      obs-support = {
        count      = 1, roles = ["observ-nginx", "observ-nfs"], instance_type = "t3a.large", root_disk_gib = 32
        data_disks = { nfs = { size_gib = 64, type = "gp3", encrypted = true, retain_on_pause = true } }
      }
    }
  }
  assert {
    condition     = length(aws_instance.host) == 6 && aws_instance.host["fixture-main-3"].instance_type == "t3a.xlarge" && one(aws_instance.host["fixture-main-3"].root_block_device).volume_size == 96
    error_message = "Changed count/type/root disk inputs must reach the actual EC2 resources."
  }
  assert {
    condition     = length(aws_ebs_volume.data) == 4 && aws_ebs_volume.data["fixture-support-1/postgres"].size == 50
    error_message = "Changing compute must not introduce a second storage/database owner."
  }
}

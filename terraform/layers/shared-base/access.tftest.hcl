mock_provider "aws" {
  mock_data "aws_ami" {
    defaults = { id = "ami-00000000000000000", architecture = "x86_64" }
  }
  mock_data "aws_ec2_instance_type" {
    defaults = { supported_architectures = ["x86_64"] }
  }
}

variables {
  shared_base_id = "test-base"
  aws_profile    = "fixture-profile"
  account_id     = "000000000000"
  region         = "ap-south-1"
  shared_vms = {
    wireguard = {
      count = 1, roles = ["wireguard"], instance_type = "t3.medium", root_disk_gib = 24, data_disks = {}
    }
  }
  access_configuration = {
    ami_id               = "ami-00000000000000000"
    availability_zones   = ["ap-south-1a", "ap-south-1b"]
    network_cidr         = "10.0.0.0/16"
    public_subnet_cidrs  = ["10.0.1.0/24", "10.0.2.0/24"]
    private_subnet_cidrs = ["10.0.3.0/24", "10.0.4.0/24"]
    vpn_cidr             = "10.200.0.0/24"
    udp_port             = 51820
    mtu                  = 1330
  }
}

run "one_shared_host_and_no_nat" {
  command = plan
  assert {
    condition     = output.contract.inventory.vm_count == 1 && output.contract.resource_handoff.vm_counts.total_created_by_this_root == 1 && output.contract.resource_handoff.nat_gateways == 0 && output.contract.resource_handoff.elastic_ips == 1
    error_message = "Inventory must count the shared support host once and the gateway's own Elastic IP once, with no unapproved NAT gateway or NAT address."
  }
}

run "disk_and_instance_inputs_propagate" {
  command = plan
  variables {
    shared_vms = {
      wireguard = { count = 1, roles = ["wireguard"], instance_type = "t3.large", root_disk_gib = 48, data_disks = {} }
    }
  }
  assert {
    condition     = output.contract.inventory.machines[0].instance_type == "t3.large" && output.contract.inventory.machines[0].root_disk_gib == 48
    error_message = "Shared compute configuration must propagate without editing source."
  }
}

run "reject_unrepresented_second_host" {
  command = plan
  variables {
    shared_vms = {
      wireguard = { count = 2, roles = ["wireguard"], instance_type = "t3.medium", root_disk_gib = 24, data_disks = {} }
    }
  }
  expect_failures = [var.shared_vms]
}

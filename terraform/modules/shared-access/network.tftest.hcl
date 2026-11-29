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
  host           = { instance_type = "t3.medium", root_disk_gib = 64 }
  configuration = {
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

run "protected_access_host" {
  command = plan
  assert {
    condition     = aws_instance.wireguard.root_block_device[0].tags["sandbox-kit-environment"] == "shared-sandbox-kit"
    error_message = "Access root disks must be identified as shared, independently of any environment ID."
  }
  assert {
    condition     = length(aws_security_group.wireguard.ingress) == 1 && alltrue([for rule in aws_security_group.wireguard.ingress : rule.protocol == "udp" && rule.from_port == 51820 && rule.to_port == 51820])
    error_message = "Public ingress must expose only authenticated WireGuard UDP, with no SSH or HTTP management port."
  }
  assert {
    condition     = aws_instance.wireguard.root_block_device[0].encrypted && aws_instance.wireguard.metadata_options[0].http_tokens == "required" && aws_instance.wireguard.credit_specification[0].cpu_credits == "standard"
    error_message = "Encrypt host state, require IMDSv2 and avoid unbounded T3 surplus credit charges."
  }
}

run "reject_vpn_vpc_overlap" {
  command = plan
  variables {
    configuration = merge(var.configuration, { vpn_cidr = "10.0.8.0/24" })
  }
  expect_failures = [aws_vpc.shared]
}

run "reject_subnet_outside_vpc" {
  command = plan
  variables {
    configuration = merge(var.configuration, { private_subnet_cidrs = ["10.0.3.0/24", "10.1.4.0/24"] })
  }
  expect_failures = [aws_vpc.shared]
}

run "reject_overlapping_subnets" {
  command = plan
  variables {
    configuration = merge(var.configuration, { private_subnet_cidrs = ["10.0.1.0/24", "10.0.4.0/24"] })
  }
  expect_failures = [aws_vpc.shared]
}

run "reject_wrong_instance_architecture" {
  command = plan
  override_data {
    target = data.aws_ec2_instance_type.selected
    values = { supported_architectures = ["arm64"] }
  }
  expect_failures = [aws_instance.wireguard]
}

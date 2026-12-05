mock_provider "aws" {
  override_during = plan
  mock_resource "aws_instance" {
    defaults = { id = "i-0123456789abcdef0", private_ip = "10.0.3.10" }
  }
  mock_resource "aws_security_group" {
    defaults = { id = "sg-0123456789abcdef0" }
  }
}

variables {
  configuration = {
    environment_id            = "fixture-rdi"
    shared_base_id            = "fixture-base"
    profile                   = "rdi-reference"
    dns_suffix                = "labs.example.invalid"
    tags                      = {}
    environment_vms           = jsondecode(file("../../profiles/rdi-reference/machines.json")).sizes.full.groups
    shared_vms                = jsondecode(file("../../../tests/fixtures/synthetic-kit-config.json")).shared_base.vms
    shared_inventory_complete = true
    workload_settings         = {}
  }
  foundation = {
    vpc_id            = "vpc-0123456789abcdef0"
    private_subnet_id = "subnet-0123456789abcdef0"
    availability_zone = "ap-south-1a"
    vpn_cidr          = "10.0.1.30/32"
    ssh_public_key    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureFixtureFixtureFixtureFixture00 fixture"
  }
}

run "private_by_default" {
  command = plan
  override_module {
    target = module.kit
    outputs = {
      environments = { fixture-rdi = { profile = "rdi-reference", domain = "fixture-rdi.labs.example.invalid", dns_records = false, public_applications = [] } }
      dns          = { hosted_zone_id = "Z1234567890ABC" }
      aws          = { profile = "fixture", region = "ap-south-1", account_id = "111122223333" }
      compute      = { ami_id = "ami-0123456789abcdef0" }
    }
  }
  assert {
    condition = (module.public_entry.support_security_group_id == null &&
      length(module.foundation[0].instance_security_groups["fixture-rdi-main-support-1"]) == 1 &&
    length(module.foundation[0].instance_security_groups["fixture-rdi-main-control-1"]) == 1)
    error_message = "Private mode must not attach an extra security group or create a public entry."
  }
  assert {
    condition     = toset(module.foundation[0].inventory.hosts["fixture-rdi-main-support-1"].security_group_ids) == toset(module.foundation[0].instance_security_groups["fixture-rdi-main-support-1"])
    error_message = "The retained inventory must contain the Main support security groups."
  }
}

run "selected_entry_is_scoped_to_main_support" {
  command = plan
  variables {
    public_entry = { public_subnet_ids = ["subnet-1123456789abcdef0", "subnet-2123456789abcdef0"], publish_dns = false }
  }
  override_module {
    target = module.kit
    outputs = {
      environments = { fixture-rdi = { profile = "rdi-reference", domain = "fixture-rdi.labs.example.invalid", dns_records = true, public_applications = ["register-id"], dns_names = ["fixture-rdi.labs.example.invalid", "*.fixture-rdi.labs.example.invalid", "rancher.fixture-rdi.labs.example.invalid", "iam-observ.fixture-rdi.labs.example.invalid"] } }
      dns          = { hosted_zone_id = "Z1234567890ABC" }
      aws          = { profile = "fixture", region = "ap-south-1", account_id = "111122223333" }
      compute      = { ami_id = "ami-0123456789abcdef0" }
    }
  }
  assert {
    condition = (module.public_entry.support_security_group_id == "sg-0123456789abcdef0" &&
      length(module.foundation[0].instance_security_groups["fixture-rdi-main-support-1"]) == 2 &&
      length(module.foundation[0].instance_security_groups["fixture-rdi-main-control-1"]) == 1 &&
    length(module.foundation[0].instance_security_groups["fixture-rdi-observ-support-1"]) == 1)
    error_message = "Only Main support must receive the additional public-entry security group."
  }
}

run "smoke_can_run_without_foundation" {
  command = plan
  variables {
    foundation   = null
    public_entry = { public_subnet_ids = ["subnet-1123456789abcdef0", "subnet-2123456789abcdef0"], publish_dns = false, smoke_source_cidr = "198.51.100.24/32", vpc_id = "vpc-0123456789abcdef0" }
  }
  override_module {
    target = module.kit
    outputs = {
      environments = { fixture-rdi = { profile = "rdi-reference", domain = "fixture-rdi.labs.example.invalid", dns_records = true, public_applications = ["register-id"], dns_names = ["fixture-rdi.labs.example.invalid", "*.fixture-rdi.labs.example.invalid", "rancher.fixture-rdi.labs.example.invalid", "iam-observ.fixture-rdi.labs.example.invalid"] } }
      dns          = { hosted_zone_id = "Z1234567890ABC" }
      aws          = { profile = "fixture", region = "ap-south-1", account_id = "111122223333" }
      compute      = { ami_id = "ami-0123456789abcdef0" }
    }
  }
  assert {
    condition     = length(module.foundation) == 0 && module.public_entry.support_security_group_id == null && length(aws_route53_record.environment) == 0
    error_message = "A smoke plan must leave the foundation, support security group, and environment DNS absent."
  }
}

run "publication_keeps_only_main_support_attached" {
  command = plan
  variables {
    public_entry = { public_subnet_ids = ["subnet-1123456789abcdef0", "subnet-2123456789abcdef0"], publish_dns = true }
  }
  override_module {
    target = module.kit
    outputs = {
      environments = { fixture-rdi = { profile = "rdi-reference", domain = "fixture-rdi.labs.example.invalid", dns_records = true, public_applications = ["register-id", "iam"], dns_names = ["fixture-rdi.labs.example.invalid", "*.fixture-rdi.labs.example.invalid", "rancher.fixture-rdi.labs.example.invalid", "iam-observ.fixture-rdi.labs.example.invalid"] } }
      dns          = { hosted_zone_id = "Z1234567890ABC" }
      aws          = { profile = "fixture", region = "ap-south-1", account_id = "111122223333" }
      compute      = { ami_id = "ami-0123456789abcdef0" }
    }
  }
  assert {
    condition = (module.public_entry.support_security_group_id == "sg-0123456789abcdef0" &&
      length(module.foundation[0].instance_security_groups["fixture-rdi-main-support-1"]) == 2 &&
      length(module.foundation[0].instance_security_groups["fixture-rdi-main-control-1"]) == 1 &&
    length(module.foundation[0].instance_security_groups["fixture-rdi-observ-support-1"]) == 1)
    error_message = "Publication must attach the entry group only to Main support."
  }
}

run "unselected_entry_rejects_inputs" {
  command = plan
  variables {
    public_entry = { public_subnet_ids = ["subnet-1123456789abcdef0"], publish_dns = false }
  }
  override_module {
    target = module.kit
    outputs = {
      environments = { fixture-rdi = { profile = "rdi-reference", domain = "fixture-rdi.labs.example.invalid", dns_records = false, public_applications = [] } }
      dns          = { hosted_zone_id = "Z1234567890ABC" }
      aws          = { profile = "fixture", region = "ap-south-1", account_id = "111122223333" }
      compute      = { ami_id = "ami-0123456789abcdef0" }
    }
  }
  expect_failures = [var.public_entry]
}

run "public_inputs_require_a_foundation" {
  command = plan
  variables {
    foundation   = null
    public_entry = { public_subnet_ids = ["subnet-1123456789abcdef0"], publish_dns = false }
  }
  override_module {
    target = module.kit
    outputs = {
      environments = { fixture-rdi = { profile = "rdi-reference", domain = "fixture-rdi.labs.example.invalid", dns_records = false, public_applications = [] } }
      dns          = { hosted_zone_id = "Z1234567890ABC" }
      aws          = { profile = "fixture", region = "ap-south-1", account_id = "111122223333" }
      compute      = { ami_id = "ami-0123456789abcdef0" }
    }
  }
  expect_failures = [var.public_entry]
}

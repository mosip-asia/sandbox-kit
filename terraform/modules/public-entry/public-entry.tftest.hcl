mock_provider "aws" {
  mock_resource "aws_lb" {
    defaults = {
      arn      = "arn:aws:elasticloadbalancing:ap-south-1:111122223333:loadbalancer/net/example/0123456789abcdef"
      dns_name = "example.elb.amazonaws.com"
      zone_id  = "Z1234567890ABC"
    }
  }
  mock_resource "aws_lb_target_group" {
    defaults = { arn = "arn:aws:elasticloadbalancing:ap-south-1:111122223333:targetgroup/example/0123456789abcdef" }
  }
}

variables {
  environment_id      = "example-rdi"
  profile             = "rdi-reference"
  dns_suffix          = "sandbox.example.org"
  public_zone_id      = "Z1234567890ABC"
  vpc_id              = "vpc-0123456789abcdef0"
  public_subnet_ids   = ["subnet-0123456789abcdef0", "subnet-1123456789abcdef0"]
  support_instance_id = "i-0123456789abcdef0"
  support_private_ip  = "10.0.3.10"
  tags = {
    KitEnvironment          = "example-rdi"
    ManagedBy               = "mosip-sandbox-kit"
    created-by-sandbox-kit  = "true"
    sandbox-kit-environment = "example-rdi-sandbox-kit"
  }
}

run "private_by_default" {
  command = plan
  assert {
    condition = (length(aws_lb.entry) == 0 && length(aws_lb_listener.https) == 0 &&
      length(aws_security_group.entry) == 0 && length(aws_security_group.target) == 0 &&
    length(aws_route53_record.public) == 0 && output.support_security_group_id == null)
    error_message = "Default configuration must not create any public entry or DNS resources."
  }
}

run "provision_before_publishing" {
  command = plan
  variables { applications = ["register-id"] }
  assert {
    condition = (length(aws_lb.entry) == 1 && aws_lb.entry[0].internal == false &&
      aws_lb.entry[0].load_balancer_type == "network" && aws_lb_listener.https[0].port == 443 &&
      aws_lb_listener.https[0].protocol == "TCP" && aws_lb_target_group.entry[0].port == 8443 &&
    length(aws_route53_record.public) == 0)
    error_message = "The entry should terminate no TLS and publish no DNS until explicitly requested."
  }
  assert {
    condition = (length(aws_vpc_security_group_ingress_rule.entry_https) == 0 &&
      aws_vpc_security_group_egress_rule.entry_to_support[0].cidr_ipv4 == "10.0.3.10/32" &&
      aws_vpc_security_group_egress_rule.entry_to_support[0].from_port == 8443 &&
    aws_vpc_security_group_ingress_rule.support_from_entry[0].from_port == 8443)
    error_message = "Only the entry security group may reach the dedicated target port."
  }
}

run "publish_only_approved_hosts" {
  command = plan
  variables {
    applications = ["register-id"]
    publish_dns  = true
  }
  assert {
    condition     = toset(keys(aws_route53_record.public)) == toset(["register.example-rdi.sandbox.example.org", "iam.example-rdi.sandbox.example.org"])
    error_message = "Only register-id and its IAM host may receive public aliases."
  }
  assert {
    condition = (aws_vpc_security_group_ingress_rule.entry_https[0].cidr_ipv4 == "0.0.0.0/0" &&
    aws_vpc_security_group_ingress_rule.entry_https[0].from_port == 443 && aws_vpc_security_group_ingress_rule.entry_https[0].to_port == 443)
    error_message = "Publishing permits only public TCP 443 to the entry point."
  }
}

run "operator_app_rejected" {
  command = plan
  variables { applications = ["kibana"] }
  expect_failures = [var.applications]
}
run "duplicate_app_rejected" {
  command = plan
  variables { applications = ["register-id", "register-id"] }
  expect_failures = [var.applications]
}
run "other_profile_rejected" {
  command = plan
  variables {
    applications = ["register-id"]
    profile      = "other-profile"
  }
  expect_failures = [terraform_data.scope]
}
run "public_target_address_rejected" {
  command = plan
  variables {
    applications       = ["register-id"]
    support_private_ip = "8.8.8.8"
  }
  expect_failures = [terraform_data.target_scope]
}

# Mocked applies exercise ownership transitions only. They do not create AWS
# resources and do not stand in for the real guarded pause/resume/destroy path.
run "create_mock_entry" {
  command = apply
  variables {
    applications = ["register-id"]
    publish_dns  = true
  }
  assert {
    condition     = length(aws_lb.entry) == 1 && length(aws_route53_record.public) == 2
    error_message = "The selected application should have one owned entry and both public DNS names."
  }
  assert {
    condition     = aws_vpc_security_group_ingress_rule.support_from_entry[0].referenced_security_group_id == aws_security_group.entry[0].id
    error_message = "The target must accept port 8443 only from this entry's security group."
  }
}
run "remove_mock_entry" {
  command = apply
  variables {
    applications = []
    publish_dns  = false
  }
  assert {
    condition = (length(aws_lb.entry) == 0 && length(aws_security_group.entry) == 0 &&
    length(aws_security_group.target) == 0 && length(aws_route53_record.public) == 0)
    error_message = "Removing the selection must remove its owned entry and DNS resources."
  }
}

run "source_restricted_smoke_has_no_dns" {
  command = plan
  variables {
    applications      = ["register-id"]
    smoke_source_cidr = "198.51.100.24/32"
  }
  assert {
    condition = (
      length(aws_lb.entry) == 1 &&
      aws_vpc_security_group_ingress_rule.entry_https[0].cidr_ipv4 == "198.51.100.24/32" &&
      length(aws_route53_record.public) == 0
    )
    error_message = "A smoke plan must permit only the designated source and make no DNS changes."
  }
}

run "smoke_publishes_only_public_aliases" {
  command = plan
  variables {
    applications      = ["register-id"]
    smoke_source_cidr = "198.51.100.24/32"
    publish_dns       = true
  }
  assert {
    condition     = length(aws_route53_record.public) == 2 && length(aws_route53_zone.private) == 0 && length(aws_route53_record.private) == 0
    error_message = "The source-restricted smoke publishes the reviewed aliases without requiring a support host."
  }
}

run "smoke_cannot_use_an_open_cidr" {
  command = plan
  variables {
    applications      = ["register-id"]
    smoke_source_cidr = "0.0.0.0/0"
  }
  expect_failures = [var.smoke_source_cidr]
}

run "apply_source_restricted_smoke_with_mock_aws" {
  command = apply
  variables {
    applications      = ["register-id"]
    smoke_source_cidr = "198.51.100.24/32"
  }
}

run "remove_source_restricted_smoke_with_mock_aws" {
  command = apply
  variables {
    applications = []
  }
  assert {
    condition = (
      length(aws_lb.entry) == 0 &&
      length(aws_lb_listener.https) == 0 &&
      length(aws_lb_target_group.entry) == 0 &&
      length(aws_security_group.entry) == 0 &&
      length(aws_security_group.target) == 0 &&
      length(aws_vpc_security_group_ingress_rule.entry_https) == 0 &&
      length(aws_route53_record.public) == 0
    )
    error_message = "Cleanup must remove the temporary entry and leave no DNS resources."
  }
}

# Test for private hosted zones when publishing DNS
run "private_hosted_zones_created_when_publishing" {
  command = plan
  variables {
    applications = ["register-id"]
    publish_dns  = true
  }
  assert {
    condition     = length(aws_route53_zone.private) == 2 && toset(keys(aws_route53_zone.private)) == toset(["register.${var.environment_id}.${var.dns_suffix}", "iam.${var.environment_id}.${var.dns_suffix}"])
    error_message = "Only the two exact private names should get hosted zones."
  }
  assert {
    condition     = alltrue([for zone in values(aws_route53_zone.private) : one(zone.vpc).vpc_id == "vpc-0123456789abcdef0"])
    error_message = "Both private zones should use the reviewed VPC."
  }
  assert {
    condition     = length(aws_route53_record.private) == 2
    error_message = "Both private zones should have an A record."
  }
  assert {
    condition     = alltrue([for name, record in aws_route53_record.private : record.name == name && record.type == "A" && record.records == toset(["10.0.3.10"])])
    error_message = "Both records should target only the reviewed support IP."
  }
}

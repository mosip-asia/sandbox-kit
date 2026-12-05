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
  mock_resource "aws_security_group" {
    defaults = { id = "sg-0123456789abcdef0" }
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
  applications        = ["register-id"]
  tags = {
    KitEnvironment          = "example-rdi"
    KitSharedBase           = "example-base"
    KitProfile              = "rdi-reference"
    ManagedBy               = "mosip-sandbox-kit"
    created-by-sandbox-kit  = "true"
    sandbox-kit-environment = "example-rdi-sandbox-kit"
  }
}

run "prepare" {
  command = apply
  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.entry_https) == 0 && length(aws_route53_record.public) == 0
    error_message = "Prepared resources must remain inaccessible to public clients."
  }
}
run "publish_plan" {
  command = plan
  variables { publish_dns = true }
  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.entry_https) == 1 && length(aws_route53_record.public) == 2
    error_message = "Publishing plans only the public HTTPS rule and selected DNS names."
  }
}
run "publish_mock" {
  command = apply
  variables { publish_dns = true }
}
run "unpublish_plan" {
  command = plan
  variables { publish_dns = false }
  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.entry_https) == 0 && length(aws_route53_record.public) == 0
    error_message = "Unpublishing removes public ingress and public aliases."
  }
}
run "destroy_plan" {
  command = plan
  variables {
    applications = []
    publish_dns  = false
  }
  assert {
    condition = (length(aws_lb.entry) == 0 && length(aws_security_group.target) == 0 &&
    length(aws_route53_record.public) == 0)
    error_message = "Removing the application selection must plan removal of all public-entry owners."
  }
}

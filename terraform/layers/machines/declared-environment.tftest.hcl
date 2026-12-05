# D4 and D6: an offline machines plan (mock AWS) for the generated hackathon configuration.
mock_provider "aws" {}

variables {
  configuration = merge(jsondecode(file("../../modules/environment-contract/test-fixtures/hackathon-small.json")).configuration, { dns_suffix = jsondecode(file("../../../sandbox-kit.config.json")).dns.dns_suffix })
  foundation = {
    vpc_id            = "vpc-00000000000000000"
    private_subnet_id = "subnet-00000000000000000"
    availability_zone = "ap-south-1a"
    vpn_cidr          = "10.0.0.10/32"
    ssh_public_key    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureFixtureFixtureFixtureFixtureFixture00 fixture"
  }
}

run "declared_hackathon_environment_plans_two_hosts" {
  command = plan
  assert {
    condition     = length(module.foundation[0].inventory.hosts) == 2
    error_message = "One node and one support host."
  }
  assert {
    condition     = aws_security_group.foundation[0].name == "sandboxkit-hackathon-small-foundation" && aws_security_group.foundation[0].tags.KitEnvironment == "hackathon-small"
    error_message = "Names and tags follow the environment id."
  }
}

run "dns_records_follow_the_declaration" {
  command = plan
  assert {
    condition     = length(aws_route53_record.environment) == 2 && aws_route53_record.environment["apex"].name == "hackathon-small.sandbox.fixture.invalid" && aws_route53_record.environment["wildcard"].name == "*.hackathon-small.sandbox.fixture.invalid"
    error_message = "A selection environment with DNS enabled gets only apex and wildcard records."
  }
  assert {
    condition     = alltrue([for r in aws_route53_record.environment : r.type == "A" && r.ttl == 60 && r.zone_id == "ZEXAMPLE12345"])
    error_message = "The records are 60-second A records in the configured zone."
  }
}

run "profile_must_match_the_declaration" {
  command = plan
  variables {
    configuration = merge(jsondecode(file("../../modules/environment-contract/test-fixtures/hackathon-small.json")).configuration, { profile = "rdi-reference", dns_suffix = jsondecode(file("../../../sandbox-kit.config.json")).dns.dns_suffix })
  }
  expect_failures = [aws_security_group.foundation]
}

run "undeclared_environment_denied" {
  command = plan
  variables {
    configuration = merge(jsondecode(file("../../modules/environment-contract/test-fixtures/hackathon-small.json")).configuration, { environment_id = "nowhere" })
  }
  expect_failures = [aws_security_group.foundation]
}

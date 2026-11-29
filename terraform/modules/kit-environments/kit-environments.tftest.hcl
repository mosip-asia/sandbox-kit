# The checked-in file and a moved fixture: domains derive from the suffix, one reference at most.
run "checked_in_file" {
  command = plan
  assert {
    condition     = output.reference.profile == "rdi-reference" && output.reference.domain == "${output.reference.id}.${output.reference.dns_suffix}"
    error_message = "The checked-in file must declare exactly one rdi-reference environment with a derived domain."
  }
  assert {
    condition     = alltrue([for id, env in output.environments : env.domain == "${id}.${env.dns_suffix}" && contains(["rdi-reference", "hackathon"], env.profile)])
    error_message = "Every declared environment derives its domain from its id and suffix."
  }
}

run "moved_fixture" {
  command = plan
  variables { config_path = "test-fixtures/moved.json" }
  assert {
    condition     = output.reference == null
    error_message = "Two rdi-reference entries must leave no reference, so reference-only gates refuse."
  }
  assert {
    condition     = output.environments["event-1"].domain == "event-1.other.example.invalid" && output.environments["ref-a"].domain == "ref-a.moved.example.invalid" && !output.environments["event-1"].esignet_captcha
    error_message = "A per-environment suffix overrides the shared one."
  }
}

run "checked_in_scope_and_defaults" {
  command = plan
  assert {
    condition     = output.environment_role_names["sandboxkit"] == "sandboxkit-actions-env-sandboxkit" && output.environment_role_names["hackathon-small"] == "sandboxkit-actions-env-hackathon-small"
    error_message = "The registered roles follow the deployed role naming contract."
  }
  assert {
    condition     = output.aws.account_id == "999900001111" && output.aws.region == "ap-south-1" && output.aws.profile == "fixture-profile"
    error_message = "The checked-in file registers the current AWS scope."
  }
  assert {
    condition     = output.aws.state_bucket == "mosip-sandbox-kit-tfstate-${output.aws.account_id}-${output.aws.region}"
    error_message = "The state bucket defaults to the derived name."
  }
  assert {
    condition     = output.compute.ami_id == "ami-00000000000000001" && output.shared_base_id == "sandboxkit"
    error_message = "The reviewed AMI and shared base default for the registered region."
  }
}

run "minimal_fixture_uses_defaults" {
  command = plan
  variables { config_path = "test-fixtures/minimal.json" }
  assert {
    condition     = output.aws.state_bucket == "mosip-sandbox-kit-tfstate-111122223333-eu-west-1" && output.aws.profile == "fixture-profile"
    error_message = "Omitted aws settings take their defaults."
  }
  assert {
    condition     = output.compute.ami_id == null
    error_message = "No reviewed AMI exists outside ap-south-1: it must be stated, never defaulted."
  }
  assert {
    condition     = output.environments["fork-ref"].tls_mode == "provided" && output.environments["fork-ref"].esignet_captcha == false && output.shared_base_id == "sandboxkit"
    error_message = "Omitted tls, esignet and shared_base settings take their defaults."
  }
  assert {
    condition     = output.environments["fork-ref"].domain == "fork-ref.labs.example.invalid"
    error_message = "A fork's domain derives from its own suffix."
  }
}

# The names an environment's capacity stage manages follow its profile; scripts/implementation/kit_environments.py
# (dns_record_names) derives the same list.
run "dns_names_follow_the_profile" {
  command = plan
  variables { config_path = "test-fixtures/dns.json" }
  assert {
    condition     = output.dns.hosted_zone_id == "ZFIXTURE0001"
    error_message = "The hosted zone comes from the dns section."
  }
  assert {
    condition     = toset(output.environments["fork-ref"].dns_names) == toset(["fork-ref.labs.example.invalid", "*.fork-ref.labs.example.invalid", "iam-observ.fork-ref.labs.example.invalid", "rancher.fork-ref.labs.example.invalid"])
    error_message = "The reference profile manages its apex, wildcard, iam-observ and rancher names."
  }
  assert {
    condition     = toset(output.environments["fork-hack"].dns_names) == toset(["fork-hack.labs.example.invalid", "*.fork-hack.labs.example.invalid"]) && output.environments["fork-hack"].dns_records && !output.environments["fork-plain"].dns_records
    error_message = "A selection profile manages its apex and wildcard names only when it declares dns_records."
  }
}

mock_provider "aws" {}

variables {
  aws_profile          = "fixture-profile"
  account_id           = "999900001111"
  region               = "ap-south-1"
  bucket_name          = "mosip-sandbox-kit-tfstate-999900001111-ap-south-1"
  github_repository    = "mosip-asia/sandbox-kit"
  github_branch        = "main"
  github_owner_id      = "1"
  github_repository_id = "1"
  environment_ids      = ["sandboxkit", "hackathon-small"]
  shared_base_id       = "sandboxkit"
}

run "entry_permissions_are_opt_in" {
  command = plan
  assert {
    condition     = length(aws_iam_policy.reference_public_entry) == 0 && length(aws_iam_role_policy_attachment.reference_public_entry) == 0
    error_message = "Default bootstrap must not grant public-entry permissions."
  }
}

run "entry_permissions_target_the_named_reference_owner" {
  command = plan
  variables {
    enable_reference_public_entry_permissions = true
  }
  assert {
    condition = alltrue([
      for statement in jsondecode(aws_iam_policy.reference_public_entry["hackathon-small"].policy).Statement :
      contains(["ReadRegionalEntryInventory", "CreateElasticLoadBalancingServiceLinkedRole", "AuthorizeTaggedEntryRules", "TagEntryRulesOnCreation", "AttachGroupsToOwnedSupport", "ModifyInterfaceInApprovedVpc"], statement.Sid) || alltrue([
        for arn in flatten([statement.Resource]) :
        startswith(arn, "arn:aws:elasticloadbalancing:ap-south-1:999900001111:") &&
        strcontains(arn, "/sbk-public-${substr(sha256("hackathon-small"), 0, 12)}/")
      ])
    ])
    error_message = "ELB mutations must be scoped to the named entry in the target account."
  }
  assert {
    condition = one([
      for statement in jsondecode(aws_iam_policy.reference_public_entry["hackathon-small"].policy).Statement : statement
      if statement.Sid == "CreateElasticLoadBalancingServiceLinkedRole"
      ]) == {
      Sid      = "CreateElasticLoadBalancingServiceLinkedRole"
      Effect   = "Allow"
      Action   = "iam:CreateServiceLinkedRole"
      Resource = "*"
      Condition = {
        StringEquals = { "iam:AWSServiceName" = "elasticloadbalancing.amazonaws.com" }
      }
    }
    error_message = "Allow only creation of the ELB service-linked role required by the public entry."
  }
  assert {
    condition = one([
      for statement in jsondecode(aws_iam_policy.reference_public_entry["hackathon-small"].policy).Statement : statement
      if statement.Sid == "ReadRegionalEntryInventory"
      ]).Condition == { StringEquals = { "aws:RequestedRegion" = "ap-south-1" } } && contains(one([
        for statement in jsondecode(aws_iam_policy.reference_public_entry["hackathon-small"].policy).Statement : statement
        if statement.Sid == "ReadRegionalEntryInventory"
    ]).Action, "ec2:GetSecurityGroupsForVpc")
    error_message = "The entry reads, including the VPC security group lookup a network load balancer needs, stay region-pinned."
  }
  assert {
    condition = one([
      for statement in jsondecode(aws_iam_policy.reference_public_entry["hackathon-small"].policy).Statement : statement
      if statement.Sid == "AuthorizeTaggedEntryRules"
      ]) == {
      Sid      = "AuthorizeTaggedEntryRules"
      Effect   = "Allow"
      Action   = ["ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress"]
      Resource = "arn:aws:ec2:ap-south-1:999900001111:security-group-rule/*"
      Condition = {
        StringEquals = { "aws:RequestTag/KitEnvironment" = "hackathon-small", "aws:RequestedRegion" = "ap-south-1" }
      }
    }
    error_message = "Security group rules may be authorized only with the environment owner tag, in the configured region."
  }
  assert {
    condition = one([
      for statement in jsondecode(aws_iam_policy.reference_public_entry["hackathon-small"].policy).Statement : statement
      if statement.Sid == "TagEntryRulesOnCreation"
      ]) == {
      Sid      = "TagEntryRulesOnCreation"
      Effect   = "Allow"
      Action   = "ec2:CreateTags"
      Resource = "arn:aws:ec2:ap-south-1:999900001111:security-group-rule/*"
      Condition = {
        StringEquals               = { "aws:RequestTag/KitEnvironment" = "hackathon-small", "aws:RequestedRegion" = "ap-south-1" }
        "ForAnyValue:StringEquals" = { "ec2:CreateAction" = ["AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress"] }
      }
    }
    error_message = "Tagging of security group rules must be limited to creation with the owner tag."
  }
  assert {
    condition = one([
      for statement in jsondecode(aws_iam_policy.reference_public_entry["hackathon-small"].policy).Statement :
      statement.Condition if statement.Sid == "CreateNamedNetworkEntry"
      ]) == {
      StringEquals         = { "aws:RequestTag/KitEnvironment" = "hackathon-small" }
      StringEqualsIfExists = { "elasticloadbalancing:Scheme" = "internet-facing" }
    }
    error_message = "Require the owner tag and allow the provider to omit the default internet-facing scheme."
  }
  assert {
    condition     = !strcontains(aws_iam_policy.reference_public_entry["hackathon-small"].policy, "route53:")
    error_message = "The DNS override smoke test must not grant Route 53 access."
  }
  assert {
    condition = (
      aws_iam_role_policy_attachment.reference_public_entry["hackathon-small"].role ==
      aws_iam_role.actions["env-hackathon-small"].name
    )
    error_message = "The managed ELB policy must attach only to the configured RDI role."
  }
}

run "dns_permissions_are_separate" {
  command = plan
  variables {
    enable_reference_public_entry_permissions = true
  }
  assert {
    condition     = length(aws_iam_role_policy.reference_public_entry_dns) == 0
    error_message = "The source-restricted smoke role must not gain public alias writes."
  }
}

run "production_target_registration_and_host_attachment_are_scoped" {
  command = plan
  variables {
    enable_reference_public_entry_permissions = true
    foundation_permissions = {
      vpc_id            = "vpc-0123456789abcdef0"
      private_subnet_id = "subnet-0123456789abcdef0"
      allow_mutations   = true
    }
  }
  assert {
    condition = alltrue([
      for action in ["elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets"] : contains(one([
        for statement in jsondecode(aws_iam_policy.reference_public_entry["hackathon-small"].policy).Statement : statement
        if statement.Sid == "ManageNamedTargetGroup"
      ]).Action, action)
      ]) && one([
      for statement in jsondecode(aws_iam_policy.reference_public_entry["hackathon-small"].policy).Statement : statement
      if statement.Sid == "ManageNamedTargetGroup"
    ]).Resource == "arn:aws:elasticloadbalancing:ap-south-1:999900001111:targetgroup/sbk-public-${substr(sha256("hackathon-small"), 0, 12)}/*"
    error_message = "Target registration must remain scoped to the named RDI target group."
  }
  assert {
    condition = contains(one([
      for statement in jsondecode(aws_iam_role_policy.foundation_selection["hackathon-small"].policy).Statement : statement
      if statement.Sid == "ManageOnlyOwnedFoundationResources"
      ]).Action, "ec2:ModifyInstanceAttribute") && one([
      for statement in jsondecode(aws_iam_role_policy.foundation_selection["hackathon-small"].policy).Statement : statement
      if statement.Sid == "ManageOnlyOwnedFoundationResources"
    ]).Condition.StringEquals["ec2:ResourceTag/KitEnvironment"] == "hackathon-small"
    error_message = "Host security-group attachment must use the environment-owned foundation scope."
  }
  assert {
    condition = one([
      for statement in jsondecode(aws_iam_policy.reference_public_entry["hackathon-small"].policy).Statement : statement
      if statement.Sid == "AttachGroupsToOwnedSupport"
      ]).Condition.StringEquals["ec2:ResourceTag/KitEnvironment"] == "hackathon-small" && one([
      for statement in jsondecode(aws_iam_policy.reference_public_entry["hackathon-small"].policy).Statement : statement
      if statement.Sid == "ModifyInterfaceInApprovedVpc"
    ]).Condition.ArnEquals["ec2:Vpc"] == "arn:aws:ec2:ap-south-1:999900001111:vpc/vpc-0123456789abcdef0"
    error_message = "Interface changes must stay limited to owned groups and instances and the approved VPC."
  }
}

run "dns_permissions_are_scoped_to_two_names_and_create_delete" {
  command = plan
  variables {
    enable_reference_public_entry_permissions = true
    enable_reference_public_entry_dns         = true
  }
  assert {
    condition = (
      jsondecode(aws_iam_role_policy.reference_public_entry_dns["hackathon-small"].policy).Statement[0].Condition["ForAllValues:StringEquals"]["route53:ChangeResourceRecordSetsNormalizedRecordNames"] ==
      ["register.hackathon-small.sandbox.fixture.invalid", "iam.hackathon-small.sandbox.fixture.invalid"] &&
      jsondecode(aws_iam_role_policy.reference_public_entry_dns["hackathon-small"].policy).Statement[0].Condition["ForAllValues:StringEquals"]["route53:ChangeResourceRecordSetsActions"] ==
      ["CREATE", "DELETE"]
    )
    error_message = "Public DNS writes must select only the two approved names and never upsert."
  }
}

run "each_public_environment_gets_permissions_for_its_own_entry_only" {
  command = plan
  override_module {
    target = module.kit
    outputs = {
      aws                    = { account_id = "999900001111", region = "ap-south-1", state_bucket = "mosip-sandbox-kit-tfstate-999900001111-ap-south-1", profile = "fixture-profile", store_reader_roles = [] }
      compute                = { ami_id = "ami-00000000000000001" }
      dns                    = { hosted_zone_id = "ZEXAMPLE12345" }
      github_repository      = "mosip-asia/sandbox-kit"
      shared_base_id         = "sandboxkit"
      environment_role_names = {}
      reference              = null
      environments = {
        sandboxkit      = { profile = "rdi-reference", domain = "sandboxkit.sandbox.fixture.invalid", dns_records = true, dns_names = [] }
        hackathon-small = { profile = "hackathon", domain = "hackathon-small.sandbox.fixture.invalid", dns_records = true, dns_names = [] }
      }
      publics = {
        sandboxkit      = { profile = "rdi-reference", domain = "sandboxkit.sandbox.fixture.invalid", dns_records = true }
        hackathon-small = { profile = "hackathon", domain = "hackathon-small.sandbox.fixture.invalid", dns_records = true }
      }
    }
  }
  variables {
    enable_reference_public_entry_permissions = true
    enable_reference_public_entry_dns         = true
  }
  assert {
    condition = alltrue([for pair in [["sandboxkit", "hackathon-small"], ["hackathon-small", "sandboxkit"]] : (
      aws_iam_policy.reference_public_entry[pair[0]].name == "sandboxkit-public-entry-${pair[0]}" &&
      aws_iam_role_policy_attachment.reference_public_entry[pair[0]].role == "sandboxkit-actions-env-${pair[0]}" &&
      strcontains(aws_iam_policy.reference_public_entry[pair[0]].policy, "sbk-public-${substr(sha256(pair[0]), 0, 12)}/") &&
      !strcontains(aws_iam_policy.reference_public_entry[pair[0]].policy, substr(sha256(pair[1]), 0, 12)) &&
      !strcontains(aws_iam_policy.reference_public_entry[pair[0]].policy, "\"${pair[1]}\"") &&
      strcontains(aws_iam_role_policy.reference_public_entry_dns[pair[0]].policy, "register.${pair[0]}.") &&
      !strcontains(aws_iam_role_policy.reference_public_entry_dns[pair[0]].policy, "register.${pair[1]}.")
    )])
    error_message = "Each environment's role must hold permissions for its own entry and names only."
  }
}

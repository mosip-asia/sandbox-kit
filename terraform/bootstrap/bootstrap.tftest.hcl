# Bootstrap identity and the foundation policies follow the registered sandbox-kit.config.json.
# Offline: AWS is mocked, so nothing is planned against, or applied to, any account.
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
  foundation_permissions = {
    vpc_id            = "vpc-00000000000000001"
    private_subnet_id = "subnet-00000000000000001"
  }
}

run "registered_inputs_are_accepted" {
  command = plan
  assert {
    condition     = length(aws_iam_role.actions) == 3
    error_message = "One role per registered environment plus the shared base."
  }
}

run "environment_roles_may_run_a_six_hour_apply_and_the_shared_role_stays_short" {
  command = plan
  assert {
    condition     = alltrue([for k, r in aws_iam_role.actions : r.max_session_duration == (startswith(k, "env-") ? 21600 : 3600)])
    error_message = "Environment roles must allow the six-hour credentials the chain MOSIP apply requests (an AWS session cannot be refreshed inside a job); the shared-base role keeps one hour."
  }
  assert {
    condition     = alltrue([for r in aws_iam_role.actions : strcontains(r.assume_role_policy, "sts:AssumeRoleWithWebIdentity") && strcontains(r.assume_role_policy, format("repo:%s@%s/%s@%s", split("/", var.github_repository)[0], var.github_owner_id, split("/", var.github_repository)[1], var.github_repository_id))])
    error_message = "The trust policy still names exactly the registered repository."
  }
}

run "mutations_stay_off_by_default" {
  command = plan
  assert {
    condition     = !strcontains(aws_iam_role_policy.foundation[0].policy, "RunInstances") && strcontains(aws_iam_role_policy.foundation[0].policy, "ReadRegionalInventory")
    error_message = "Without allow_mutations the policy stays read-only."
  }
}

run "reference_policy_carries_the_registered_scope" {
  command = plan
  variables {
    foundation_permissions = { vpc_id = "vpc-00000000000000001", private_subnet_id = "subnet-00000000000000001", allow_mutations = true }
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.foundation[0].policy, "arn:aws:ec2:ap-south-1::image/ami-00000000000000001")
    error_message = "The AMI ARN comes from compute.ami_id and the region."
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.foundation[0].policy, "arn:aws:ec2:ap-south-1:999900001111:instance/*") && strcontains(aws_iam_role_policy.foundation[0].policy, "\"aws:RequestTag/KitEnvironment\":\"sandboxkit\"")
    error_message = "Account, region and the reference environment tag come from the registered config."
  }
  assert {
    condition     = length(aws_iam_role_policy.foundation) == 1
    error_message = "Exactly one reference policy exists."
  }
}

run "selection_policy_excludes_the_reference_environment" {
  command = plan
  assert {
    condition     = toset(keys(aws_iam_role_policy.foundation_selection)) == toset(["hackathon-small"])
    error_message = "Selection policies cover every registered environment except the reference."
  }
}

# The quota lookup is restricted to the registered account, region and EC2 quota.
run "quota_read_is_scoped_to_the_registered_ec2_quota" {
  command = plan
  variables {
    foundation_permissions = { vpc_id = "vpc-00000000000000001", private_subnet_id = "subnet-00000000000000001", allow_mutations = true }
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.foundation[0].policy, "servicequotas:GetServiceQuota") && strcontains(aws_iam_role_policy.foundation[0].policy, "arn:aws:servicequotas:ap-south-1:999900001111:ec2/L-1216C47A")
    error_message = "The read permission names only the registered account, region and EC2 quota."
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.foundation_selection["hackathon-small"].policy, "servicequotas:GetServiceQuota") && strcontains(aws_iam_role_policy.foundation_selection["hackathon-small"].policy, "arn:aws:servicequotas:ap-south-1:999900001111:ec2/L-1216C47A")
    error_message = "The existing selection policy keeps the same scoped quota read."
  }
}

# The Route 53 statements exist only for an environment that declares dns_records, are scoped to the configured zone,
# and let that environment change only its own apex and wildcard A records. The reference policy never gains them.
run "dns_statements_are_scoped_to_the_environments_own_records" {
  command = plan
  variables {
    foundation_permissions = { vpc_id = "vpc-00000000000000001", private_subnet_id = "subnet-00000000000000001", allow_mutations = true }
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.foundation_selection["hackathon-small"].policy, "arn:aws:route53:::hostedzone/ZEXAMPLE12345")
    error_message = "The DNS statements name the configured hosted zone."
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.foundation_selection["hackathon-small"].policy, "FindDnsZone")
    error_message = "Issuance may locate its hosted zone."
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.foundation_selection["hackathon-small"].policy, "ManageOwnAcmeChallenge") && strcontains(aws_iam_role_policy.foundation_selection["hackathon-small"].policy, "_acme-challenge.hackathon-small.sandbox.fixture.invalid") && !strcontains(aws_iam_role_policy.foundation_selection["hackathon-small"].policy, "_acme-challenge.sandboxkit")
    error_message = "DNS-01 challenge records are limited to the environment's own wildcard base."
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.foundation_selection["hackathon-small"].policy, "hackathon-small.sandbox.fixture.invalid") && strcontains(aws_iam_role_policy.foundation_selection["hackathon-small"].policy, "\\052.hackathon-small.sandbox.fixture.invalid")
    error_message = "Only the apex and the wildcard names are permitted."
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.foundation[0].policy, "arn:aws:route53:::hostedzone/ZEXAMPLE12345") && strcontains(aws_iam_role_policy.foundation[0].policy, "\\052.sandboxkit.sandbox.fixture.invalid") && strcontains(aws_iam_role_policy.foundation[0].policy, "iam-observ.sandboxkit.sandbox.fixture.invalid") && strcontains(aws_iam_role_policy.foundation[0].policy, "rancher.sandboxkit.sandbox.fixture.invalid")
    error_message = "The reference environment may change its apex, wildcard, iam-observ and rancher records, in the configured zone only."
  }
  assert {
    condition     = !strcontains(aws_iam_role_policy.foundation_selection["hackathon-small"].policy, "iam-observ") && !strcontains(aws_iam_role_policy.foundation_selection["hackathon-small"].policy, "rancher")
    error_message = "A selection environment never gets the observation names."
  }
}

run "dns_statements_stay_out_of_a_read_only_policy" {
  command = plan
  assert {
    condition     = !strcontains(aws_iam_role_policy.foundation_selection["hackathon-small"].policy, "route53")
    error_message = "Without mutations the foundation policy stays read-only."
  }
}

run "wrong_account_is_refused" {
  command = plan
  variables { account_id = "111122223333" }
  expect_failures = [aws_iam_role.actions]
}

run "wrong_region_is_refused" {
  command = plan
  variables { region = "eu-west-1" }
  expect_failures = [aws_iam_role.actions]
}

run "unregistered_environment_is_refused" {
  command = plan
  variables { environment_ids = ["sandboxkit", "not-in-the-config"] }
  expect_failures = [aws_iam_role.actions]
}

run "wrong_repository_is_refused" {
  command = plan
  variables { github_repository = "other-org/other-kit" }
  expect_failures = [aws_iam_role.actions]
}

# A different fork: same code, other account, region, AMI, environments and repository.
run "different_fork_gets_its_own_policy" {
  command = plan
  override_module {
    target = module.kit
    outputs = {
      aws               = { account_id = "111122223333", region = "eu-west-1", state_bucket = "fork-tfstate", profile = "forkprofile" }
      compute           = { ami_id = "ami-0123456789abcdef0" }
      shared_base_id    = "forkbase"
      github_repository = "other-org/other-kit"
      environments      = { fork-ref = { profile = "rdi-reference" }, fork-hack = { profile = "hackathon" } }
      reference         = { id = "fork-ref", profile = "rdi-reference" }
    }
  }
  variables {
    account_id             = "111122223333"
    region                 = "eu-west-1"
    bucket_name            = "fork-tfstate"
    github_repository      = "other-org/other-kit"
    environment_ids        = ["fork-ref", "fork-hack"]
    shared_base_id         = "forkbase"
    foundation_permissions = { vpc_id = "vpc-00000000000000001", private_subnet_id = "subnet-00000000000000001", allow_mutations = true }
  }
  assert {
    condition     = strcontains(aws_iam_role_policy.foundation[0].policy, "arn:aws:ec2:eu-west-1::image/ami-0123456789abcdef0") && strcontains(aws_iam_role_policy.foundation[0].policy, "arn:aws:ec2:eu-west-1:111122223333:instance/*")
    error_message = "The fork's AMI, region and account appear in its policy."
  }
  assert {
    condition     = !strcontains(aws_iam_role_policy.foundation[0].policy, "999900001111") && !strcontains(aws_iam_role_policy.foundation[0].policy, "ap-south-1") && !strcontains(aws_iam_role_policy.foundation[0].policy, "sandboxkit\"")
    error_message = "No original account, region or environment remains in the fork's policy."
  }
  assert {
    condition     = toset(keys(aws_iam_role_policy.foundation_selection)) == toset(["fork-hack"])
    error_message = "The fork's selection environment gets its own policy."
  }
}

run "shared_role_may_update_only_the_vpn_peer_document" {
  command = plan
  assert {
    condition = alltrue([for s in jsondecode(aws_iam_role_policy.shared_document.policy).Statement :
    s.Resource == "arn:aws:ssm:ap-south-1:999900001111:document/SandboxKit-VpnPeers" && s.Effect == "Allow" && s.Condition.StringEquals["aws:RequestedRegion"] == "ap-south-1"])
    error_message = "The shared-base role's SSM rights stay on the one VPN peer document, in the registered region."
  }
  assert {
    condition = alltrue([for a in flatten([for s in jsondecode(aws_iam_role_policy.shared_document.policy).Statement : s.Action]) :
    startswith(a, "ssm:") && !contains(["ssm:DeleteDocument", "ssm:SendCommand", "ssm:StartSession", "ssm:ModifyDocumentPermission"], a)])
    error_message = "The shared-base role can neither delete the document, nor run it, nor share it."
  }
  assert {
    condition     = length(flatten([for s in jsondecode(aws_iam_role_policy.shared_document.policy).Statement : s.Action])) == 9
    error_message = "Five read actions and four update actions, nothing more."
  }
}

run "shared_role_may_only_look_at_start_and_stop_the_gateway" {
  command = plan
  assert {
    condition = alltrue([for a in flatten([for s in jsondecode(aws_iam_role_policy.shared_gateway.policy).Statement : s.Action]) :
    !contains(["ec2:TerminateInstances", "ec2:DeleteVpc", "ec2:DeleteNatGateway", "ec2:ReleaseAddress", "ec2:DeleteRoute", "ec2:ModifyInstanceAttribute", "ec2:RunInstances", "iam:PassRole", "ssm:SendCommand", "ssm:CreateDocument", "ssm:DeleteDocument"], a) && !endswith(a, ":*")])
    error_message = "The shared-base role can neither terminate the gateway, nor change the network, NAT, routes or addresses, nor create or delete documents, nor use IAM, nor run commands."
  }
  assert {
    condition = alltrue([for s in jsondecode(aws_iam_role_policy.shared_gateway.policy).Statement :
    s.Condition.StringEquals["aws:RequestedRegion"] == "ap-south-1" && s.Effect == "Allow"])
    error_message = "Every gateway statement is pinned to the registered region."
  }
  assert {
    condition = alltrue([for s in jsondecode(aws_iam_role_policy.shared_gateway.policy).Statement :
      length(setintersection(toset(s.Action), toset(["ec2:StartInstances", "ec2:StopInstances"]))) == 0 ||
    (s.Condition.StringEquals["ec2:ResourceTag/KitRole"] == "wireguard" && length(s.Condition.StringEquals["ec2:ResourceTag/KitSharedBase"]) > 0)])
    error_message = "Start and stop apply only to the instance tagged as this shared base's wireguard gateway."
  }
  assert {
    condition     = length(flatten([for s in jsondecode(aws_iam_role_policy.shared_gateway.policy).Statement : s.Action])) == 6
    error_message = "Four look actions and two start and stop actions, nothing more."
  }
}

mock_provider "aws" {}

variables {
  account_id                  = "123456789012"
  region                      = "ap-south-1"
  bucket_name                 = "kit-protected-example"
  state_bucket_name           = "kit-state-example"
  shared_base_id              = "shared-test"
  environment_id              = "sandboxkit"
  runner_role_name            = "sandboxkit-actions-env-sandboxkit"
  registered_runner_role_name = "sandboxkit-actions-env-sandboxkit"
  kms_key_arn                 = "arn:aws:kms:ap-south-1:123456789012:key/12345678-abcd"
}

run "isolated_store" {
  command = plan
  assert {
    condition     = aws_s3_bucket_versioning.store.versioning_configuration[0].status == "Enabled"
    error_message = "Versioning must be enabled."
  }
  assert {
    condition     = aws_s3_bucket_public_access_block.store.block_public_policy && aws_s3_bucket_public_access_block.store.restrict_public_buckets
    error_message = "Public policies must be blocked."
  }
  assert {
    condition = alltrue([
      for statement in jsondecode(aws_iam_role_policy.runner.policy).Statement :
      !contains(statement.Action, "ec2:DescribeVpcs") || (statement.Resource == "*" && statement.Condition.StringEquals["aws:RequestedRegion"] == "ap-south-1")
    ]) && contains(flatten([for statement in jsondecode(aws_iam_role_policy.runner.policy).Statement : statement.Action]), "s3:GetEncryptionConfiguration")
    error_message = "Shared reads must be regional and include state bucket encryption metadata."
  }
  assert {
    condition = alltrue([
      for statement in jsondecode(aws_iam_role_policy.runner.policy).Statement :
      !contains(statement.Action, "s3:GetBucketPolicy") || statement.Resource == "arn:aws:s3:::kit-protected-example"
    ]) && alltrue([
      for statement in jsondecode(aws_iam_role_policy.runner.policy).Statement :
      !contains(statement.Action, "kms:GetKeyPolicy") || statement.Resource == "arn:aws:kms:ap-south-1:123456789012:key/12345678-abcd"
    ])
    error_message = "Verifier reads must stay scoped to the environment store."
  }
  assert {
    condition     = aws_iam_role_policy.runner.role == "sandboxkit-actions-env-sandboxkit"
    error_message = "The existing registered role must be used."
  }
}
run "reject_other_role" {
  command = plan
  variables { runner_role_name = "other-role" }
  expect_failures = [aws_s3_bucket.store]
}
run "reject_shared_bucket" {
  command = plan
  variables { bucket_name = "kit-state-example" }
  expect_failures = [aws_s3_bucket.store]
}
run "cleanup_denies_writes_and_limits_exception" {
  command = plan
  variables {
    cleanup_generation = "generation-1"
    cleanup_role_name  = "cleanup-operator"
  }
  assert {
    condition = alltrue([
      for statement in jsondecode(aws_s3_bucket_policy.store.policy).Statement :
      statement.Sid != "DenyDeletionExceptCleanupRole" || statement.Condition.ArnNotEquals["aws:PrincipalArn"] == "arn:aws:iam::123456789012:role/cleanup-operator"
    ]) && contains([for statement in jsondecode(aws_s3_bucket_policy.store.policy).Statement : statement.Sid], "DenyWritesDuringCleanup")
    error_message = "Cleanup must use a distinct role and block writes."
  }
}
run "reject_runner_cleanup" {
  command = plan
  variables {
    cleanup_generation = "generation-1"
    cleanup_role_name  = "sandboxkit-actions-env-sandboxkit"
  }
  expect_failures = [aws_s3_bucket.store]
}

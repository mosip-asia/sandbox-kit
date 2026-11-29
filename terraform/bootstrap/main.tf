terraform {
  required_version = "= 1.16.0"
  # The initial backend cannot depend on the bucket it creates. Keep this state
  # private and checkpoint it to the new versioned bucket after every apply.
  backend "local" {}
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 5.92.0"
    }
  }
}

# The registered scope: account, region, environments, AMI and reference environment from
# sandbox-kit.config.json. The operator inputs below must agree with it (see the preconditions).
module "kit" {
  source = "../modules/kit-environments"
}

variable "aws_profile" {
  type = string
  validation {
    condition     = length(trimspace(var.aws_profile)) > 0
    error_message = "An explicit AWS profile is required; never use the default profile for bootstrap."
  }
}
variable "account_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "Supply the verified twelve-digit target AWS account."
  }
}
variable "region" { type = string }
variable "bucket_name" { type = string }
variable "github_repository" {
  type = string
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "Use an exact owner/repository without wildcards."
  }
}
variable "github_branch" {
  type = string
  validation {
    condition     = can(regex("^[A-Za-z0-9_./-]+$", var.github_branch))
    error_message = "Use an exact trusted branch without wildcards."
  }
}
variable "github_owner_id" {
  description = "Verified immutable GitHub owner ID for the actual repository OIDC subject."
  type        = string
  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.github_owner_id))
    error_message = "Supply the verified numeric owner ID; wildcards are prohibited."
  }
}
variable "github_repository_id" {
  description = "Verified immutable GitHub repository ID, never inferred from its name."
  type        = string
  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.github_repository_id))
    error_message = "Supply the verified numeric repository ID; wildcards are prohibited."
  }
}
variable "environment_ids" {
  type = set(string)
  validation {
    condition     = length(var.environment_ids) > 0 && alltrue([for id in var.environment_ids : can(regex("^[a-z][a-z0-9-]{0,38}[a-z0-9]$", id))])
    error_message = "Register explicit environment IDs; wildcards are not permitted."
  }
}
variable "shared_base_id" {
  type = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,38}[a-z0-9]$", var.shared_base_id))
    error_message = "Supply an explicit shared-base identity."
  }
}

provider "aws" {
  profile             = var.aws_profile
  region              = var.region
  allowed_account_ids = [var.account_id]
  default_tags {
    tags = {
      ManagedBy              = "mosip-sandbox-kit", KitOwner = "bootstrap"
      created-by-sandbox-kit = "true", sandbox-kit-environment = "shared-sandbox-kit"
    }
  }
}

resource "aws_s3_bucket" "state" {
  bucket        = var.bucket_name
  force_destroy = false
  lifecycle { prevent_destroy = true }
}
resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}
resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_policy" "tls_only" {
  bucket = aws_s3_bucket.state.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport", Effect = "Deny", Principal = "*", Action = "s3:*"
      Resource  = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
  # AWS retrieves the provider certificate thumbprint. No copied thumbprint pin.
  lifecycle { prevent_destroy = true }
}

locals {
  bucket_arn = "arn:aws:s3:::${var.bucket_name}"
  # A separate shared role prevents an environment role from changing shared state.
  operations = merge({ for id in var.environment_ids : "env-${id}" => {
    state_prefix = "environments/${id}"
    guard_key    = "guards/environments/${id}.lock"
    } }, { "shared-${var.shared_base_id}" = {
    state_prefix = "shared/${var.shared_base_id}/base"
    guard_key    = "guards/shared/${var.shared_base_id}.lock"
  } })
}

resource "aws_iam_role" "actions" {
  for_each   = local.operations
  depends_on = [aws_iam_openid_connect_provider.github]
  name       = "sandboxkit-actions-${each.key}"
  # Environment jobs: most take under two hours, the chain's MOSIP apply job up to 270 minutes. Credentials must cover the job, guard release and diagnostics,
  # and an AWS session cannot be refreshed inside a job, so this is the hard ceiling: 6 hours (21600 s). The shared-base role keeps one hour.
  max_session_duration = startswith(each.key, "env-") ? 21600 : 3600
  lifecycle {
    # Bootstrap grants GitHub OIDC trust for one account, bucket, repository and set of environments.
    # They must be exactly what the reviewed sandbox-kit.config.json registers, never a different target.
    precondition {
      condition = (var.account_id == module.kit.aws.account_id && var.region == module.kit.aws.region &&
        var.bucket_name == module.kit.aws.state_bucket && var.github_repository == module.kit.github_repository &&
      var.shared_base_id == module.kit.shared_base_id && alltrue([for id in var.environment_ids : contains(keys(module.kit.environments), id)]))
      error_message = "Bootstrap inputs must match the account, region, state bucket, repository, shared base and environments registered in sandbox-kit.config.json."
    }
  }
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::${var.account_id}:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = { StringEquals = {
        "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
        "token.actions.githubusercontent.com:sub" = "repo:${split("/", var.github_repository)[0]}@${var.github_owner_id}/${split("/", var.github_repository)[1]}@${var.github_repository_id}:ref:refs/heads/${var.github_branch}"
      } }
    }]
  })
}

resource "aws_iam_role_policy" "backend" {
  for_each = local.operations
  name     = "sandboxkit-scoped-state"
  role     = aws_iam_role.actions[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "ListOwnState", Effect = "Allow", Action = "s3:ListBucket", Resource = local.bucket_arn
        Condition = { StringLike = { "s3:prefix" = [each.value.state_prefix, "${each.value.state_prefix}/*", each.value.guard_key] } }
      },
      {
        Sid      = "OwnState", Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"]
        Resource = "${local.bucket_arn}/${each.value.state_prefix}/*"
      },
      {
        Sid      = "OwnLayerLocks", Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
        Resource = "${local.bucket_arn}/${each.value.state_prefix}/*.tflock"
      },
      {
        Sid      = "OwnOperationGuard", Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
        Resource = "${local.bucket_arn}/${each.value.guard_key}"
      }
    ]
  })
}

output "backend" {
  value = { bucket = aws_s3_bucket.state.id, region = var.region, encrypt = true, use_lockfile = true }
}
output "actions_roles" {
  value = { for name, role in aws_iam_role.actions : name => role.arn }
}

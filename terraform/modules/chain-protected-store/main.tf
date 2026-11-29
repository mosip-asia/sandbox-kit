# Isolated foundation only. Its policies are not an effective-permissions audit.
# Cleanup mode must be separately reviewed after teardown and audit.
# Its role requires a separately granted, generation-scoped deletion permission.
variable "account_id" { type = string }
variable "region" { type = string }
variable "bucket_name" { type = string }
variable "state_bucket_name" { type = string }
variable "shared_base_id" { type = string }
variable "environment_id" { type = string }
variable "runner_role_name" { type = string }
# Caller must supply the role from the registered environment scope, not user input.
variable "registered_runner_role_name" { type = string }
variable "kms_key_arn" { type = string }
variable "cleanup_generation" {
  type    = string
  default = ""
}
variable "cleanup_role_name" {
  type    = string
  default = ""
}

resource "aws_s3_bucket" "store" {
  bucket = var.bucket_name
  lifecycle {
    prevent_destroy = true
    precondition {
      condition = (can(regex("^[0-9]{12}$", var.account_id)) &&
        can(regex("^[a-z][a-z0-9-]{0,38}[a-z0-9]$", var.environment_id)) &&
        can(regex("^[a-z][a-z0-9-]{0,38}[a-z0-9]$", var.shared_base_id)) &&
        var.bucket_name != var.state_bucket_name &&
        var.runner_role_name == var.registered_runner_role_name &&
        can(regex("^[a-zA-Z0-9+=,.@_-]{1,64}$", var.registered_runner_role_name)) &&
        can(regex("^arn:aws:kms:${var.region}:${var.account_id}:key/[a-zA-Z0-9-]+$", var.kms_key_arn)) &&
        ((var.cleanup_generation == "" && var.cleanup_role_name == "") ||
          (can(regex("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}$", var.cleanup_generation)) &&
      can(regex("^[a-zA-Z0-9+=,.@_-]{1,64}$", var.cleanup_role_name)) && var.cleanup_role_name != var.runner_role_name)))
      error_message = "Supply distinct buckets and the registered environment role and identities."
    }
  }
}
resource "aws_s3_bucket_public_access_block" "store" {
  depends_on              = [aws_s3_bucket.store]
  bucket                  = var.bucket_name
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_versioning" "store" {
  depends_on = [aws_s3_bucket.store]
  bucket     = var.bucket_name
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "store" {
  depends_on = [aws_s3_bucket.store]
  bucket     = var.bucket_name
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
  }
}
locals {
  bucket_arn      = "arn:aws:s3:::${var.bucket_name}"
  prefix          = "environments/${var.environment_id}"
  objects         = "${local.bucket_arn}/${local.prefix}/*"
  cleanup_enabled = var.cleanup_generation != ""
  cleanup_arn     = "arn:aws:iam::${var.account_id}:role/${var.cleanup_role_name}"
  cleanup_objects = "${local.bucket_arn}/${local.prefix}/generations/${var.cleanup_generation}/generated-secrets/*"
}
resource "aws_iam_role_policy" "runner" {
  role = var.runner_role_name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:GetBucketVersioning", "s3:GetBucketAcl", "s3:GetBucketLocation", "s3:GetEncryptionConfiguration", "s3:GetBucketPublicAccessBlock", "s3:GetBucketPolicy"], Resource = local.bucket_arn },
      { Effect = "Allow", Action = ["s3:ListBucketVersions"], Resource = local.bucket_arn,
      Condition = { StringLike = { "s3:prefix" = ["${local.prefix}/*"] } } },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"], Resource = local.objects },
      { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = var.kms_key_arn },
      { Effect = "Allow", Action = ["kms:DescribeKey", "kms:GetKeyRotationStatus", "kms:GetKeyPolicy"], Resource = var.kms_key_arn },
      { Effect = "Allow", Action = ["iam:ListRolePolicies", "iam:GetRolePolicy"], Resource = "arn:aws:iam::${var.account_id}:role/${var.runner_role_name}" },
      { Effect = "Allow", Action = ["s3:GetBucketVersioning", "s3:GetEncryptionConfiguration"], Resource = "arn:aws:s3:::${var.state_bucket_name}" },
      { Effect = "Allow", Action = ["s3:GetObject"], Resource = "arn:aws:s3:::${var.state_bucket_name}/shared/${var.shared_base_id}/base/terraform.tfstate" },
      { Effect = "Allow", Action = ["ec2:DescribeVpcs", "ec2:DescribeSubnets"], Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = var.region } } }
    ]
  })
}
# Attach only while a reviewed cleanup window is open. Effective permissions
# of the cleanup role must be independently verified before this is used.
resource "aws_iam_role_policy" "cleanup" {
  count = local.cleanup_enabled ? 1 : 0
  role  = var.cleanup_role_name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:ListBucketVersions"], Resource = local.bucket_arn,
      Condition = { StringLike = { "s3:prefix" = ["${local.prefix}/generations/${var.cleanup_generation}/generated-secrets/*"] } } },
      { Effect = "Allow", Action = ["s3:DeleteObjectVersion"], Resource = local.cleanup_objects }
    ]
  })
}
resource "aws_s3_bucket_policy" "store" {
  bucket     = var.bucket_name
  depends_on = [aws_s3_bucket_versioning.store, aws_s3_bucket_public_access_block.store]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      { Sid = "DenyInsecureTransport", Effect = "Deny", Principal = "*", Action = "s3:*", Resource = [local.bucket_arn, "${local.bucket_arn}/*"], Condition = { Bool = { "aws:SecureTransport" = "false" } } },

      { Sid = "DenyVersioningChanges", Effect = "Deny", Principal = "*", Action = "s3:PutBucketVersioning", Resource = local.bucket_arn },
      { Sid = "DenyUnconditionalWrites", Effect = "Deny", Principal = "*", Action = "s3:PutObject", Resource = "${local.bucket_arn}/*", Condition = { Null = { "s3:if-none-match" = "true", "s3:if-match" = "true" } } },
      { Sid = "DenyMasterdataCacheOverwrite", Effect = "Deny", Principal = "*", Action = "s3:PutObject", Resource = "${local.bucket_arn}/environments/*/cache/masterdata-contract/*", Condition = { StringNotEquals = { "s3:if-none-match" = "*" } } },
      { Sid = "DenySecretOverwrite", Effect = "Deny", Principal = "*", Action = "s3:PutObject", Resource = "${local.bucket_arn}/environments/*/generations/*/generated-secrets/*", Condition = { StringNotEquals = { "s3:if-none-match" = "*" } } },
      { Sid = "DenyWrongEncryption", Effect = "Deny", Principal = "*", Action = "s3:PutObject", Resource = "${local.bucket_arn}/*", Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" } } },
      { Sid = "DenyWrongKey", Effect = "Deny", Principal = "*", Action = "s3:PutObject", Resource = "${local.bucket_arn}/*", Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = var.kms_key_arn } } },
      { Sid = "DenyOtherObjectReaders", Effect = "Deny", Principal = "*", Action = ["s3:GetObject", "s3:GetObjectVersion"], Resource = "${local.bucket_arn}/*", Condition = { ArnNotEquals = { "aws:PrincipalArn" = [for name in concat([var.runner_role_name], sort(var.reader_role_names)) : "arn:aws:iam::${var.account_id}:role/${name}"] } } },
      { Sid = "DenyOtherObjectWriters", Effect = "Deny", Principal = "*", Action = "s3:PutObject", Resource = "${local.bucket_arn}/*", Condition = { ArnNotEquals = { "aws:PrincipalArn" = "arn:aws:iam::${var.account_id}:role/${var.runner_role_name}" } } }
      ], jsondecode(local.cleanup_enabled ? jsonencode([
        { Sid = "DenyDeletionExceptCleanupRole", Effect = "Deny", Principal = "*", Action = ["s3:DeleteObject", "s3:DeleteObjectVersion"], Resource = "${local.bucket_arn}/*", Condition = { ArnNotEquals = { "aws:PrincipalArn" = local.cleanup_arn } } },
        { Sid = "DenyWritesDuringCleanup", Effect = "Deny", Principal = "*", Action = "s3:PutObject", Resource = "${local.bucket_arn}/*" }
        ]) : jsonencode([
        { Sid = "DenyDeletion", Effect = "Deny", Principal = "*", Action = ["s3:DeleteObject", "s3:DeleteObjectVersion"], Resource = "${local.bucket_arn}/*" }
    ])))
  })
}
variable "reader_role_names" {
  type    = list(string)
  default = []
}
output "bucket" { value = var.bucket_name }
output "kms_key_arn" { value = var.kms_key_arn }

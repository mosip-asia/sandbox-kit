# Proposed foundation-runner permission extension. Disabled until its exact
# policy plan is reviewed and separately approved; existing roles stay unchanged.
variable "foundation_permissions" {
  type    = object({ vpc_id = string, private_subnet_id = string, allow_mutations = optional(bool, false) })
  default = null
}

resource "aws_iam_role_policy" "foundation" {
  count = var.foundation_permissions == null || module.kit.reference == null ? 0 : 1
  name  = "sandboxkit-foundation-test"
  role  = aws_iam_role.actions["env-${module.kit.reference.id}"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [for statement in concat([
      {
        Sid       = "ReadRegionalInventory", Effect = "Allow"
        Action    = ["ec2:Describe*", "ec2:GetConsoleOutput"], Resource = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.region } }
      },
      {
        Sid       = "ReadEc2StandardQuota", Effect = "Allow"
        Action    = "servicequotas:GetServiceQuota"
        Resource  = "arn:aws:servicequotas:${var.region}:${var.account_id}:ec2/L-1216C47A"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.region } }
      },
      {
        Sid = "LaunchApprovedDependencies", Effect = "Allow", Action = "ec2:RunInstances"
        Resource = [
          "arn:aws:ec2:${var.region}::image/${module.kit.compute.ami_id}",
          "arn:aws:ec2:${var.region}:${var.account_id}:subnet/${var.foundation_permissions.private_subnet_id}",
          "arn:aws:ec2:${var.region}:${var.account_id}:network-interface/*"
        ]
        Condition = { StringEquals = { "aws:RequestedRegion" = var.region } }
      },
      {
        Sid       = "UseOwnedAccessResources", Effect = "Allow", Action = "ec2:RunInstances"
        Resource  = ["arn:aws:ec2:${var.region}:${var.account_id}:security-group/*", "arn:aws:ec2:${var.region}:${var.account_id}:key-pair/*"]
        Condition = { StringEquals = { "ec2:ResourceTag/KitEnvironment" = module.kit.reference.id, "aws:RequestedRegion" = var.region } }
      },
      {
        Sid       = "CreateTaggedMachinesAndDisks", Effect = "Allow"
        Action    = ["ec2:RunInstances", "ec2:CreateVolume"]
        Resource  = ["arn:aws:ec2:${var.region}:${var.account_id}:instance/*", "arn:aws:ec2:${var.region}:${var.account_id}:volume/*"]
        Condition = { StringEquals = { "aws:RequestTag/KitEnvironment" = module.kit.reference.id, "aws:RequestedRegion" = var.region } }
      },
      {
        Sid       = "CreateSecurityGroupInApprovedVpc", Effect = "Allow", Action = "ec2:CreateSecurityGroup"
        Resource  = "arn:aws:ec2:${var.region}:${var.account_id}:vpc/${var.foundation_permissions.vpc_id}"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.region } }
      },
      {
        Sid       = "CreateTaggedSecurityGroup", Effect = "Allow", Action = "ec2:CreateSecurityGroup"
        Resource  = "arn:aws:ec2:${var.region}:${var.account_id}:security-group/*"
        Condition = { StringEquals = { "aws:RequestTag/KitEnvironment" = module.kit.reference.id, "aws:RequestedRegion" = var.region } }
      },
      {
        Sid       = "ImportTaggedKey", Effect = "Allow", Action = "ec2:ImportKeyPair"
        Resource  = "arn:aws:ec2:${var.region}:${var.account_id}:key-pair/*"
        Condition = { StringEquals = { "aws:RequestTag/KitEnvironment" = module.kit.reference.id, "aws:RequestedRegion" = var.region } }
      },
      {
        Sid = "TagAtCreation", Effect = "Allow", Action = "ec2:CreateTags", Resource = "arn:aws:ec2:${var.region}:${var.account_id}:*/*"
        Condition = { StringEquals = { "aws:RequestTag/KitEnvironment" = module.kit.reference.id, "aws:RequestedRegion" = var.region },
        "ForAnyValue:StringEquals" = { "ec2:CreateAction" = ["RunInstances", "CreateVolume", "CreateSecurityGroup", "ImportKeyPair"] } }
      },
      {
        Sid = "ManageOnlyOwnedFoundationResources", Effect = "Allow"
        Action = ["ec2:StartInstances", "ec2:StopInstances", "ec2:TerminateInstances", "ec2:ModifyInstanceAttribute",
          "ec2:AttachVolume", "ec2:DetachVolume", "ec2:DeleteVolume", "ec2:DeleteKeyPair", "ec2:DeleteSecurityGroup",
          "ec2:AuthorizeSecurityGroupIngress", "ec2:RevokeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
        "ec2:RevokeSecurityGroupEgress", "ec2:CreateTags", "ec2:DeleteTags"]
        Resource  = "arn:aws:ec2:${var.region}:${var.account_id}:*/*"
        Condition = { StringEquals = { "ec2:ResourceTag/KitEnvironment" = module.kit.reference.id, "aws:RequestedRegion" = var.region } }
      }
    ], local.dns_statements[module.kit.reference.id]) : statement if var.foundation_permissions.allow_mutations || contains(["ReadRegionalInventory", "ReadEc2StandardQuota"], statement.Sid)]
  })
  lifecycle {
    precondition {
      condition     = var.account_id == module.kit.aws.account_id && var.region == module.kit.aws.region && contains(var.environment_ids, module.kit.reference.id)
      error_message = "Foundation permissions are restricted to the account, region and reference environment registered in sandbox-kit.config.json."
    }
  }
}

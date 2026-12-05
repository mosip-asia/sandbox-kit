# Opt in only when a reviewed public-entry lifecycle is ready to use this role.
variable "enable_reference_public_entry_permissions" {
  type    = bool
  default = false
}

locals {
  reference_entry_name   = "sbk-public-${substr(sha256(try(module.kit.reference.id, "")), 0, 12)}"
  reference_entry_prefix = "arn:aws:elasticloadbalancing:${var.region}:${var.account_id}"
  reference_entry_lb     = "${local.reference_entry_prefix}:loadbalancer/net/${local.reference_entry_name}/*"
  reference_entry_target = "${local.reference_entry_prefix}:targetgroup/${local.reference_entry_name}/*"
  reference_entry_listen = "${local.reference_entry_prefix}:listener/net/${local.reference_entry_name}/*/*"
}

resource "aws_iam_policy" "reference_public_entry" {
  count = var.enable_reference_public_entry_permissions && module.kit.reference != null ? 1 : 0
  name  = "sandboxkit-reference-public-entry"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid    = "ReadRegionalEntryInventory"
        Effect = "Allow"
        Action = [
          "elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeLoadBalancerAttributes",
          "elasticloadbalancing:DescribeListeners", "elasticloadbalancing:DescribeListenerAttributes",
          "elasticloadbalancing:DescribeTargetGroups", "elasticloadbalancing:DescribeTargetGroupAttributes",
          "elasticloadbalancing:DescribeTargetHealth", "elasticloadbalancing:DescribeTags",
          # A network load balancer with security groups asks EC2 which groups exist in its VPC.
          "ec2:GetSecurityGroupsForVpc"
        ]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.region } }
      },
      {
        Sid      = "CreateElasticLoadBalancingServiceLinkedRole"
        Effect   = "Allow"
        Action   = "iam:CreateServiceLinkedRole"
        Resource = "*"
        Condition = {
          StringEquals = {
            "iam:AWSServiceName" = "elasticloadbalancing.amazonaws.com"
          }
        }
      },
      {
        # A rule that is being created has no tag to evaluate yet, so the foundation policy's ResourceTag condition cannot
        # allow it. Authorize only rules that carry this environment's owner tag at creation.
        Sid      = "AuthorizeTaggedEntryRules"
        Effect   = "Allow"
        Action   = ["ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress"]
        Resource = "arn:aws:ec2:${var.region}:${var.account_id}:security-group-rule/*"
        Condition = { StringEquals = {
          "aws:RequestTag/KitEnvironment" = module.kit.reference.id
          "aws:RequestedRegion"           = var.region
        } }
      },
      {
        Sid      = "TagEntryRulesOnCreation"
        Effect   = "Allow"
        Action   = "ec2:CreateTags"
        Resource = "arn:aws:ec2:${var.region}:${var.account_id}:security-group-rule/*"
        Condition = {
          StringEquals = {
            "aws:RequestTag/KitEnvironment" = module.kit.reference.id
            "aws:RequestedRegion"           = var.region
          }
          "ForAnyValue:StringEquals" = { "ec2:CreateAction" = ["AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress"] }
        }
      },
      {
        Sid      = "CreateNamedNetworkEntry"
        Effect   = "Allow"
        Action   = "elasticloadbalancing:CreateLoadBalancer"
        Resource = local.reference_entry_lb
        Condition = {
          StringEquals = { "aws:RequestTag/KitEnvironment" = module.kit.reference.id }
          # The pinned provider omits Scheme for an internet-facing load balancer.
          StringEqualsIfExists = { "elasticloadbalancing:Scheme" = "internet-facing" }
        }
      },
      {
        Sid       = "CreateNamedTargetGroup"
        Effect    = "Allow"
        Action    = "elasticloadbalancing:CreateTargetGroup"
        Resource  = local.reference_entry_target
        Condition = { StringEquals = { "aws:RequestTag/KitEnvironment" = module.kit.reference.id } }
      },
      {
        Sid      = "TagNamedEntryOnCreation"
        Effect   = "Allow"
        Action   = "elasticloadbalancing:AddTags"
        Resource = [local.reference_entry_lb, local.reference_entry_target]
        Condition = { StringEquals = {
          "elasticloadbalancing:CreateAction" = ["CreateLoadBalancer", "CreateTargetGroup"]
          "aws:RequestTag/KitEnvironment"     = module.kit.reference.id
        } }
      },
      {
        Sid      = "ManageNamedNetworkEntry"
        Effect   = "Allow"
        Action   = ["elasticloadbalancing:DeleteLoadBalancer", "elasticloadbalancing:ModifyLoadBalancerAttributes"]
        Resource = local.reference_entry_lb
      },
      {
        Sid      = "ManageNamedTargetGroup"
        Effect   = "Allow"
        Action   = ["elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets", "elasticloadbalancing:ModifyTargetGroupAttributes", "elasticloadbalancing:DeleteTargetGroup"]
        Resource = local.reference_entry_target
      },
      {
        Sid       = "CreateTcpListenerOnNamedEntry"
        Effect    = "Allow"
        Action    = "elasticloadbalancing:CreateListener"
        Resource  = local.reference_entry_lb
        Condition = { StringEquals = { "elasticloadbalancing:ListenerProtocol" = "TCP" } }
      },
      {
        Sid      = "DeleteListenerOnNamedEntry"
        Effect   = "Allow"
        Action   = "elasticloadbalancing:DeleteListener"
        Resource = local.reference_entry_listen
      },
      {
        # Attaching the entry's target group to Main support is authorized on the group and the instance as well as the interface.
        Sid      = "AttachGroupsToOwnedSupport"
        Effect   = "Allow"
        Action   = "ec2:ModifyNetworkInterfaceAttribute"
        Resource = ["arn:aws:ec2:${var.region}:${var.account_id}:security-group/*", "arn:aws:ec2:${var.region}:${var.account_id}:instance/*"]
        Condition = { StringEquals = {
          "ec2:ResourceTag/KitEnvironment" = module.kit.reference.id
          "aws:RequestedRegion"            = var.region
        } }
      },
      ], var.foundation_permissions == null ? [] : [
      {
        # Launch leaves the primary interface untagged, so it can only be limited to the approved VPC.
        Sid      = "ModifyInterfaceInApprovedVpc"
        Effect   = "Allow"
        Action   = "ec2:ModifyNetworkInterfaceAttribute"
        Resource = "arn:aws:ec2:${var.region}:${var.account_id}:network-interface/*"
        Condition = {
          ArnEquals    = { "ec2:Vpc" = "arn:aws:ec2:${var.region}:${var.account_id}:vpc/${try(var.foundation_permissions.vpc_id, "")}" }
          StringEquals = { "aws:RequestedRegion" = var.region }
        }
      },
    ])
  })
  lifecycle {
    precondition {
      condition     = var.account_id == module.kit.aws.account_id && var.region == module.kit.aws.region && contains(var.environment_ids, module.kit.reference.id)
      error_message = "Public entry permissions require the configured reference environment, region and account."
    }
  }
}

resource "aws_iam_role_policy_attachment" "reference_public_entry" {
  count      = var.enable_reference_public_entry_permissions && module.kit.reference != null ? 1 : 0
  role       = aws_iam_role.actions["env-${module.kit.reference.id}"].name
  policy_arn = aws_iam_policy.reference_public_entry[0].arn
}

# Public alias writes are separately enabled after the VPN DNS path is ready.
variable "enable_reference_public_entry_dns" {
  type    = bool
  default = false
}

resource "aws_iam_role_policy" "reference_public_entry_dns" {
  count = var.enable_reference_public_entry_dns && module.kit.reference != null ? 1 : 0
  name  = "sandboxkit-reference-public-entry-dns"
  role  = aws_iam_role.actions["env-${module.kit.reference.id}"].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ChangeOnlyReviewedPublicNames"
        Effect   = "Allow"
        Action   = "route53:ChangeResourceRecordSets"
        Resource = "arn:aws:route53:::hostedzone/${coalesce(local.dns_zone_id, "unset")}"
        Condition = {
          "ForAllValues:StringEquals" = {
            "route53:ChangeResourceRecordSetsNormalizedRecordNames" = [
              "register.${module.kit.reference.domain}",
              "iam.${module.kit.reference.domain}",
            ]
            "route53:ChangeResourceRecordSetsRecordTypes" = ["A"]
            "route53:ChangeResourceRecordSetsActions"     = ["CREATE", "DELETE"]
          }
          Null = {
            "route53:ChangeResourceRecordSetsNormalizedRecordNames" = "false"
            "route53:ChangeResourceRecordSetsRecordTypes"           = "false"
            "route53:ChangeResourceRecordSetsActions"               = "false"
          }
        }
      },
      {
        # Private zone IDs are assigned during publication and therefore cannot
        # be listed in advance. The operator explicitly authorized this scope.
        Sid      = "ManagePrivateHostedZones"
        Effect   = "Allow"
        Action   = "route53:*"
        Resource = "*"
      }
    ]
  })
  lifecycle {
    precondition {
      condition = (var.enable_reference_public_entry_permissions &&
        var.account_id == module.kit.aws.account_id && var.region == module.kit.aws.region &&
        local.dns_zone_id != null &&
      try(module.kit.environments[module.kit.reference.id].dns_records, false))
      error_message = "Public alias permissions require enabled entry permissions and the registered RDI hosted zone."
    }
  }
}

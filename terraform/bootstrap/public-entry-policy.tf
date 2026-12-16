# Opt in only when a reviewed public-entry lifecycle is ready to use this role.
variable "enable_reference_public_entry_permissions" {
  type    = bool
  default = false
}

# Each environment that selects public access gets its own policy, on its own role, for its own entry only.
locals {
  public_entry_environments = var.enable_reference_public_entry_permissions ? module.kit.publics : {}
  public_entry_arn_prefix   = "arn:aws:elasticloadbalancing:${var.region}:${var.account_id}"
  public_entry_arns = { for id in keys(local.public_entry_environments) : id => {
    load_balancer = "${local.public_entry_arn_prefix}:loadbalancer/net/sbk-public-${substr(sha256(id), 0, 12)}/*"
    target_group  = "${local.public_entry_arn_prefix}:targetgroup/sbk-public-${substr(sha256(id), 0, 12)}/*"
    listener      = "${local.public_entry_arn_prefix}:listener/net/sbk-public-${substr(sha256(id), 0, 12)}/*/*"
  } }
}

resource "aws_iam_policy" "reference_public_entry" {
  for_each = local.public_entry_environments
  name     = "sandboxkit-public-entry-${each.key}"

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
          "aws:RequestTag/KitEnvironment" = each.key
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
            "aws:RequestTag/KitEnvironment" = each.key
            "aws:RequestedRegion"           = var.region
          }
          "ForAnyValue:StringEquals" = { "ec2:CreateAction" = ["AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress"] }
        }
      },
      {
        Sid      = "CreateNamedNetworkEntry"
        Effect   = "Allow"
        Action   = "elasticloadbalancing:CreateLoadBalancer"
        Resource = local.public_entry_arns[each.key].load_balancer
        Condition = {
          StringEquals = { "aws:RequestTag/KitEnvironment" = each.key }
          # The pinned provider omits Scheme for an internet-facing load balancer.
          StringEqualsIfExists = { "elasticloadbalancing:Scheme" = "internet-facing" }
        }
      },
      {
        Sid       = "CreateNamedTargetGroup"
        Effect    = "Allow"
        Action    = "elasticloadbalancing:CreateTargetGroup"
        Resource  = local.public_entry_arns[each.key].target_group
        Condition = { StringEquals = { "aws:RequestTag/KitEnvironment" = each.key } }
      },
      {
        Sid      = "TagNamedEntryOnCreation"
        Effect   = "Allow"
        Action   = "elasticloadbalancing:AddTags"
        Resource = [local.public_entry_arns[each.key].load_balancer, local.public_entry_arns[each.key].target_group]
        Condition = { StringEquals = {
          "elasticloadbalancing:CreateAction" = ["CreateLoadBalancer", "CreateTargetGroup"]
          "aws:RequestTag/KitEnvironment"     = each.key
        } }
      },
      {
        Sid      = "ManageNamedNetworkEntry"
        Effect   = "Allow"
        Action   = ["elasticloadbalancing:DeleteLoadBalancer", "elasticloadbalancing:ModifyLoadBalancerAttributes"]
        Resource = local.public_entry_arns[each.key].load_balancer
      },
      {
        Sid      = "ManageNamedTargetGroup"
        Effect   = "Allow"
        Action   = ["elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets", "elasticloadbalancing:ModifyTargetGroupAttributes", "elasticloadbalancing:DeleteTargetGroup"]
        Resource = local.public_entry_arns[each.key].target_group
      },
      {
        Sid       = "CreateTcpListenerOnNamedEntry"
        Effect    = "Allow"
        Action    = "elasticloadbalancing:CreateListener"
        Resource  = local.public_entry_arns[each.key].load_balancer
        Condition = { StringEquals = { "elasticloadbalancing:ListenerProtocol" = "TCP" } }
      },
      {
        Sid      = "DeleteListenerOnNamedEntry"
        Effect   = "Allow"
        Action   = "elasticloadbalancing:DeleteListener"
        Resource = local.public_entry_arns[each.key].listener
      },
      {
        # Attaching the entry's target group to Main support is authorized on the group and the instance as well as the interface.
        Sid      = "AttachGroupsToOwnedSupport"
        Effect   = "Allow"
        Action   = "ec2:ModifyNetworkInterfaceAttribute"
        Resource = ["arn:aws:ec2:${var.region}:${var.account_id}:security-group/*", "arn:aws:ec2:${var.region}:${var.account_id}:instance/*"]
        Condition = { StringEquals = {
          "ec2:ResourceTag/KitEnvironment" = each.key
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
      condition     = var.account_id == module.kit.aws.account_id && var.region == module.kit.aws.region && contains(var.environment_ids, each.key)
      error_message = "Public entry permissions require a registered environment in the configured region and account."
    }
  }
}

resource "aws_iam_role_policy_attachment" "reference_public_entry" {
  for_each   = local.public_entry_environments
  role       = aws_iam_role.actions["env-${each.key}"].name
  policy_arn = aws_iam_policy.reference_public_entry[each.key].arn
}

# Public alias writes are separately enabled after the VPN DNS path is ready.
variable "enable_reference_public_entry_dns" {
  type    = bool
  default = false
}

resource "aws_iam_role_policy" "reference_public_entry_dns" {
  for_each = var.enable_reference_public_entry_dns ? module.kit.publics : {}
  name     = "sandboxkit-public-entry-dns"
  role     = aws_iam_role.actions["env-${each.key}"].id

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
              "register.${each.value.domain}",
              "iam.${each.value.domain}",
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
      each.value.dns_records)
      error_message = "Public alias permissions require enabled entry permissions and the registered hosted zone."
    }
  }
}

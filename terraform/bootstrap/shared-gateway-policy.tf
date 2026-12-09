# What the shared-base role may do so that Deploy and Destroy can stop the access gateway when no environment needs it and start it again:
# look at the gateway and its status, and start and stop that one instance (selected by the tags this shared base puts on it).
# There is no termination, no volume or address change, no network, no route and no NAT, no SSM document create or delete, and no IAM here. The VPN document stays in place and is kept current by the document policy. Releasing the NAT gateway stays with the administrator until nothing outside AWS allowlists its address.
# The scope is by tag (KitSharedBase and KitRole on the instance), and the environment and foundation roles may create tags on their own resources, so a role that is already trusted to run this repository's workflows could in principle
# tag an instance of its own as the gateway. It would only make the shared role able to stop that instance (and make every deploy refuse with gateway_ambiguous); a deny on those tag keys for the other roles is the follow-up if that matters.
# The gateway keeps its own Elastic IP while stopped, and the hosts, the disk and the keys stay. scripts/implementation/review_bootstrap.py accepts exactly these statements and nothing wider.
locals {
  shared_gateway_statements = [
    {
      Sid       = "ReadGatewayState", Effect = "Allow"
      Action    = ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "ec2:DescribeAddresses", "ssm:DescribeInstanceInformation"]
      Resource  = "*"
      Condition = { StringEquals = { "aws:RequestedRegion" = var.region } }
    },
    {
      Sid      = "StartAndStopTheGateway", Effect = "Allow"
      Action   = ["ec2:StartInstances", "ec2:StopInstances"]
      Resource = "arn:aws:ec2:${var.region}:${var.account_id}:instance/*"
      Condition = { StringEquals = {
        "aws:RequestedRegion"           = var.region
        "ec2:ResourceTag/KitSharedBase" = var.shared_base_id
        "ec2:ResourceTag/KitRole"       = "wireguard"
      } }
    }
  ]
}

resource "aws_iam_role_policy" "shared_gateway" {
  name   = "kit-shared-gateway"
  role   = aws_iam_role.actions["shared-${var.shared_base_id}"].id
  policy = jsonencode({ Version = "2012-10-17", Statement = local.shared_gateway_statements })
}

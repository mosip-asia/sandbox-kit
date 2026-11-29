# Each environment's workflow role may manage personal VPN peers, and nothing else in SSM: run the one SandboxKit-VpnPeers document, only on the gateway of the
# registered shared base, and read a command's result (peer settings only: public keys and addresses, never a private key).
# scripts/implementation/review_bootstrap.py accepts exactly these three statements and nothing wider.
locals {
  vpn_access_statements = [
    {
      Sid       = "RunVpnPeerDocument", Effect = "Allow", Action = "ssm:SendCommand"
      Resource  = "arn:aws:ssm:${var.region}:${var.account_id}:document/SandboxKit-VpnPeers"
      Condition = { StringEquals = { "aws:RequestedRegion" = var.region } }
    },
    {
      Sid      = "TargetOnlyTheGateway", Effect = "Allow", Action = "ssm:SendCommand"
      Resource = "arn:aws:ec2:${var.region}:${var.account_id}:instance/*"
      Condition = { StringEquals = {
        "aws:RequestedRegion"           = var.region
        "ssm:resourceTag/KitRole"       = "wireguard"
        "ssm:resourceTag/KitSharedBase" = var.shared_base_id
      } }
    },
    {
      # Command results carry no resource-level scope.
      Sid       = "ReadVpnPeerResult", Effect = "Allow", Action = "ssm:GetCommandInvocation", Resource = "*"
      Condition = { StringEquals = { "aws:RequestedRegion" = var.region } }
    }
  ]
}

resource "aws_iam_role_policy" "vpn_access" {
  for_each = toset(var.environment_ids)
  name     = "sandboxkit-vpn-access"
  role     = aws_iam_role.actions["env-${each.key}"].id
  policy   = jsonencode({ Version = "2012-10-17", Statement = local.vpn_access_statements })
}

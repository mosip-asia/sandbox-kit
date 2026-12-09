# The shared-base role may keep the one VPN peer document in step with the repository, and nothing else beyond its own state and guard: read it, update it
# (a new version), make a version the default, and manage its tags. It cannot create the document: a missing document, like any other change of the shared base, is the administrator's. There is no delete, no other SSM document, no EC2 and no IAM here; replacing the gateway, changing the network
# or any other shared-base resource stays with the administrator. The workflow that uses this role plans with `-target` on the document and refuses a plan that touches anything else
# (.github/workflows/sandbox-kit-shared-document.yml). scripts/implementation/review_bootstrap.py accepts exactly these two statements and nothing wider.
locals {
  shared_document_arn = "arn:aws:ssm:${var.region}:${var.account_id}:document/SandboxKit-VpnPeers"
  shared_document_statements = [
    {
      Sid       = "ReadVpnPeerDocument", Effect = "Allow"
      Action    = ["ssm:DescribeDocument", "ssm:DescribeDocumentPermission", "ssm:GetDocument", "ssm:ListDocumentVersions", "ssm:ListTagsForResource"]
      Resource  = local.shared_document_arn
      Condition = { StringEquals = { "aws:RequestedRegion" = var.region } }
    },
    {
      Sid       = "UpdateVpnPeerDocument", Effect = "Allow"
      Action    = ["ssm:UpdateDocument", "ssm:UpdateDocumentDefaultVersion", "ssm:AddTagsToResource", "ssm:RemoveTagsFromResource"]
      Resource  = local.shared_document_arn
      Condition = { StringEquals = { "aws:RequestedRegion" = var.region } }
    }
  ]
}

resource "aws_iam_role_policy" "shared_document" {
  name   = "kit-shared-document"
  role   = aws_iam_role.actions["shared-${var.shared_base_id}"].id
  policy = jsonencode({ Version = "2012-10-17", Statement = local.shared_document_statements })
}

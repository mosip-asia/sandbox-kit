# Apply only through a separately reviewed key-only plan, before the store plan.
variable "environment_id" { type = string }
variable "account_id" { type = string }
resource "aws_kms_key" "store" {
  policy                  = jsonencode({ Version = "2012-10-17", Statement = [{ Sid = "EnableAccountAdministration", Effect = "Allow", Principal = { AWS = "arn:aws:iam::${var.account_id}:root" }, Action = "kms:*", Resource = "*" }] })
  description             = "Protected chain store for ${var.environment_id}"
  enable_key_rotation     = true
  multi_region            = false
  deletion_window_in_days = 30
  lifecycle { prevent_destroy = true }
}
output "kms_key_arn" { value = aws_kms_key.store.arn }

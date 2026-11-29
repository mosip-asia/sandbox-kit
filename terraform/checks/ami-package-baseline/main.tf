terraform {
  required_version = "= 1.16.0"
  backend "local" {}
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 5.92.0" }
  }
}

# Diagnostic only: no public IP, internet route, ingress, egress, IAM profile or key.
# The approved operator provisions/disposes it; Actions can only read its console.
# Identity comes from sandbox-kit.config.json: the registered AWS scope, AMI and reference environment.
# With no reference environment declared, module.kit.reference is null and this check refuses to plan.
module "kit" {
  source = "../../modules/kit-environments"
}

locals {
  environment_id = module.kit.reference.id
}

provider "aws" {
  profile             = module.kit.aws.profile
  region              = module.kit.aws.region
  allowed_account_ids = [module.kit.aws.account_id]
  default_tags {
    tags = {
      Name                    = "sandboxkit-ami-package-baseline"
      ManagedBy               = "mosip-sandbox-kit"
      created-by-sandbox-kit  = "true"
      sandbox-kit-environment = "${local.environment_id}-sandbox-kit"
      KitEnvironment          = local.environment_id
      KitPurpose              = "ami-package-baseline"
    }
  }
}
resource "aws_vpc" "probe" {
  cidr_block = "10.253.0.0/24"
}
resource "aws_subnet" "probe" {
  vpc_id                  = aws_vpc.probe.id
  cidr_block              = "10.253.0.0/28"
  availability_zone       = "${module.kit.aws.region}a"
  map_public_ip_on_launch = false
}
resource "aws_security_group" "probe" {
  name        = "sandboxkit-ami-package-baseline"
  description = "No network access; read package baseline through authenticated EC2 console"
  vpc_id      = aws_vpc.probe.id
  ingress     = []
  egress      = []
}
resource "aws_instance" "probe" {
  ami                         = module.kit.compute.ami_id
  instance_type               = "t3a.micro"
  subnet_id                   = aws_subnet.probe.id
  vpc_security_group_ids      = [aws_security_group.probe.id]
  associate_public_ip_address = false
  user_data                   = file("${path.module}/capture-packages.sh")
  user_data_replace_on_change = true
  volume_tags = {
    ManagedBy               = "mosip-sandbox-kit"
    created-by-sandbox-kit  = "true"
    sandbox-kit-environment = "${local.environment_id}-sandbox-kit"
    KitEnvironment          = local.environment_id
    KitPurpose              = "ami-package-baseline"
  }
  root_block_device {
    volume_size           = 16
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = true
  }
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
  credit_specification { cpu_credits = "standard" }
}
output "instance_id" { value = aws_instance.probe.id }
output "owned_vpc_id" { value = aws_vpc.probe.id }

mock_provider "aws" {}

variables {
  shared_base_id         = "sandboxkit"
  public_subnet_id       = "subnet-00000000000000001"
  private_route_table_id = "rtb-00000000000000001"
}

run "disabled_creates_nothing" {
  command = plan
  assert {
    condition     = length(aws_nat_gateway.shared) == 0 && length(aws_eip.nat) == 0 && length(aws_route.private_internet) == 0
    error_message = "Egress must remain absent until explicitly enabled in a reviewed plan."
  }
}

run "one_gateway_one_address_one_route" {
  command = plan
  variables { enabled = true }
  assert {
    condition     = length(aws_nat_gateway.shared) == 1 && length(aws_eip.nat) == 1 && length(aws_route.private_internet) == 1
    error_message = "The small test must own exactly one gateway, address and private default route."
  }
  assert {
    condition     = aws_route.private_internet[0].destination_cidr_block == "0.0.0.0/0" && aws_route.private_internet[0].route_table_id == var.private_route_table_id && aws_nat_gateway.shared[0].subnet_id == var.public_subnet_id
    error_message = "Only the selected shared private route table may receive the internet route."
  }
}

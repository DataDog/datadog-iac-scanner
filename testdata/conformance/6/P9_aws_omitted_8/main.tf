# Each resource omits Optional attributes whose planned value facts.json gives.

resource "aws_subnet" "s" {
  vpc_id     = "vpc-12345678"
  cidr_block = "10.0.0.0/24"
}

resource "aws_vpc" "v" {}

resource "aws_vpc_endpoint" "gateway" {
  vpc_id       = "vpc-12345678"
  service_name = "com.amazonaws.us-east-1.s3"
}

resource "aws_vpc_endpoint" "resource" {
  vpc_id                     = "vpc-12345678"
  vpc_endpoint_type          = "Resource"
  resource_configuration_arn = "arn:aws:vpc-lattice:us-east-1:123456789012:resourceconfiguration/rcfg-conf"
}

data "aws_iam_policy_document" "d" {
  statement {
    actions       = ["s3:GetObject"]
    not_resources = ["arn:aws:s3:::conf/*"]
  }
}

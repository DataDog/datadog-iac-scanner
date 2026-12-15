# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_route_table" "v4" {
  vpc_id = "vpc-12345678"
  route {
    ipv6_cidr_block = "::/0"
    gateway_id      = "igw-12345678"
  }
}

resource "aws_route_table" "v6" {
  vpc_id = "vpc-12345678"
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = "igw-12345678"
  }
}

resource "aws_s3_bucket" "b" {
  versioning {}
}

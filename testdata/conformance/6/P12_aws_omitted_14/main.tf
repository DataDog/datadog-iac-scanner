# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_opensearch_domain" "d" {
  domain_name = "conf"
  advanced_security_options {
    enabled = true
  }
  vpc_options {
    subnet_ids = ["subnet-1"]
  }
}

resource "aws_redshift_cluster" "c" {
  cluster_identifier = "conf"
  node_type          = "dc2.large"
}

resource "aws_route" "v4" {
  route_table_id              = "rtb-12345678"
  destination_ipv6_cidr_block = "::/0"
  gateway_id                  = "igw-12345678"
}

resource "aws_route" "v6" {
  route_table_id         = "rtb-12345678"
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = "igw-12345678"
}

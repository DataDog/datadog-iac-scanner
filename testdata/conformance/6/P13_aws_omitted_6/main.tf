resource "aws_network_acl" "n" {
  vpc_id = "vpc-12345678"
  ingress {
    protocol  = "-1"
    rule_no   = 100
    action    = "allow"
    from_port = 0
    to_port   = 0
  }
}

resource "aws_network_acl_rule" "v4" {
  network_acl_id = "acl-12345678"
  rule_number    = 100
  protocol       = "-1"
  rule_action    = "allow"
  cidr_block     = "10.0.0.0/8"
}

resource "aws_network_acl_rule" "v6" {
  network_acl_id  = "acl-12345678"
  rule_number     = 101
  protocol        = "-1"
  rule_action     = "allow"
  ipv6_cidr_block = "::/0"
}

locals {
  cidrs = ["0.0.0.0/0"]
}

resource "aws_security_group" "sg" {
  name = "sg"

  dynamic "ingress" {
    for_each = local.cidrs
    content {
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }
}

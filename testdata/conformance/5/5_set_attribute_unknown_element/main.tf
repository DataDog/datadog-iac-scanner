# ingress is a set attribute in aws 5.100.0 and in the embedded aws 6.75.0
# schema, so the plan and the payload hold its elements in the same order, not
# the order written here. The last block written has an unknown value.
resource "aws_security_group" "y" {
  name = "conformance-5-set-attribute"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port       = 80
    to_port         = 80
    protocol        = "tcp"
    security_groups = [aws_security_group.u.id]
  }
}

resource "aws_security_group" "u" {
  name = "conformance-5-set-attribute-source"
}

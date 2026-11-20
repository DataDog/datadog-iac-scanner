variable "internal" {
  default = "10.1.0.0/16"
}
variable "open" {
  default = "10.0.0.0/8"
}
resource "aws_security_group" "sg" {
  name = "x"
  ingress {
    # dd-iac-scan ignore-line
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.internal]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.open]
  }
}

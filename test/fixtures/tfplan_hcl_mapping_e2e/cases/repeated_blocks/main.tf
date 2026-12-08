variable "c" {
  default = "10.0.0.0/8"
}
resource "aws_security_group" "sg" {
  name = "x"
  ingress {
    # dd-iac-scan ignore-line
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["10.1.0.0/16"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.c]
  }
}

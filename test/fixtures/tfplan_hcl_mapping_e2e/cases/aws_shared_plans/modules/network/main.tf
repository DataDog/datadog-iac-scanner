variable "cidr" {
  type = string
}

variable "allowed_cidr" {
  type    = string
  default = "0.0.0.0/0"
}

resource "aws_vpc" "this" {
  cidr_block = var.cidr
}

resource "aws_security_group" "ssh" {
  name   = "ssh"
  vpc_id = aws_vpc.this.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.allowed_cidr]
  }
}

module "subnets" {
  source = "./subnets"
  vpc_id = aws_vpc.this.id
  public = true
}

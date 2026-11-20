variable "vpc_id" {
  type = string
}

variable "public" {
  type = bool
}

resource "aws_subnet" "this" {
  vpc_id                  = var.vpc_id
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = var.public
}

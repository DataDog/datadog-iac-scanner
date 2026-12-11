variable "v" {
  type    = bool
  default = true
}

resource "aws_instance" "s" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  ebs_optimized = var.v
}

variable "n" {
  type = number
}

resource "aws_instance" "s" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  count         = var.n
  ebs_optimized = true
}

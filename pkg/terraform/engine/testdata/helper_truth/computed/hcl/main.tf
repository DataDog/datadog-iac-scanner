resource "aws_instance" "other" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
}

resource "aws_instance" "s" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  ebs_optimized = aws_instance.other.ebs_optimized
}

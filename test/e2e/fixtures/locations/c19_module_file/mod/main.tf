resource "aws_ebs_volume" "v" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = false
  tags = {
    owner = file("${path.module}/owner.txt")
  }
}

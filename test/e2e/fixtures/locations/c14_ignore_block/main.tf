# dd-iac-scan ignore-block
resource "aws_ebs_volume" "v" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = false
}

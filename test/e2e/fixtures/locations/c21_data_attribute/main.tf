data "aws_caller_identity" "c" {}

resource "aws_ebs_volume" "v" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = false
  tags = {
    owner = data.aws_caller_identity.c.account_id
  }
}

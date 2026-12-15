resource "aws_s3_bucket" "m" {
  for_each = toset(["a", "b"])
  bucket   = each.key
}

resource "aws_ebs_volume" "v" {
  for_each          = aws_s3_bucket.m
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = false
  tags = {
    bucket = each.value.arn
  }
}

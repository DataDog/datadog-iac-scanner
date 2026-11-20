resource "aws_s3_bucket" "this" {
  acl = "public-read"
}

data "aws_s3_bucket" "this" {
  bucket = aws_s3_bucket.this.id
}

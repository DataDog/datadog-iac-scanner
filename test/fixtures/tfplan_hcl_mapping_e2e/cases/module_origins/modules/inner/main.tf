resource "aws_s3_bucket" "inner" {
  bucket = "inner"
  acl    = "public-read"
}

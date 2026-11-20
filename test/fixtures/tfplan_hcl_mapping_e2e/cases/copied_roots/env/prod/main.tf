resource "aws_s3_bucket" "logs" {
  bucket = "prod-logs"
  acl    = "public-read"
}

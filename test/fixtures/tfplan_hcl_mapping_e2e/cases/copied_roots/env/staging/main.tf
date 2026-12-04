resource "aws_s3_bucket" "logs" {
  bucket = "staging-logs"
  acl    = "public-read"
}

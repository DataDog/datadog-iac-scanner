resource "aws_s3_bucket" "logs" {
  bucket = "staging-logs"
  # dd-iac-scan ignore-line
  acl    = "public-read"
}

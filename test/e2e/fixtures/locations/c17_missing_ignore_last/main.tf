resource "aws_s3_bucket_acl" "a" {
  bucket = "b"

  # dd-iac-scan ignore-line
  expected_bucket_owner = "123456789012"
}

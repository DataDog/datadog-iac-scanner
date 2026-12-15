# dd-iac-scan ignore-line
resource "aws_s3_bucket_acl" "a" {
  bucket = "b"

  expected_bucket_owner = "123456789012"
}

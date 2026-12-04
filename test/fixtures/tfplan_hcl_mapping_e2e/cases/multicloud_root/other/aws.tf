variable "acl" {}

# other root, padded so its lines differ from own

resource "aws_s3_bucket" "logs" {
  bucket = "other-logs"
  acl    = var.acl
}

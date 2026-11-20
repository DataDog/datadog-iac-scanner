variable "acl" {}
variable "b_only" {}

# b root, padded so its lines differ from a

resource "aws_s3_bucket" "logs" {
  bucket = "b-logs"
  acl    = var.acl
}

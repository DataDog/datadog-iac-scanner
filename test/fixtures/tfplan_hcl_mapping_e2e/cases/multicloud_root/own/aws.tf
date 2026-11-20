variable "acl" {}
resource "aws_s3_bucket" "logs" {
  bucket = "own-logs"
  acl    = var.acl
}

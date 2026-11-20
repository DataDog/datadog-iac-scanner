variable "acl" {}
resource "aws_s3_bucket" "logs" {
  bucket = "a-logs"
  acl    = var.acl
}
resource "aws_s3_bucket" "a_only" {
  bucket = "a-only"
}

variable "bucket" {}
variable "acl" {}
resource "aws_s3_bucket" "this" {
  bucket = var.bucket
  acl    = var.acl
}

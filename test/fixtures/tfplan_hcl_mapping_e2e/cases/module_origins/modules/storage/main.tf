variable "acl" {
  default = "private"
}
resource "aws_s3_bucket" "this" {
  bucket = "storage"
  acl    = var.acl
}
module "inner" {
  source = "../inner"
}

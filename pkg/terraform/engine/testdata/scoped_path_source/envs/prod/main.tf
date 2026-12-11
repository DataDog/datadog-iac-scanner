module "b" {
  source = "${path.module}/../../modules/bucket"
  acl    = "private"
}

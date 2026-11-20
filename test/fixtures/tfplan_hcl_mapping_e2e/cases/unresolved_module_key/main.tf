variable "buckets" {}
module "store" {
  source   = "./modules/store"
  for_each = var.buckets
  name     = each.key
}

module "storage" {
  source = "./modules/storage"
  acl    = "public-read"
}
module "defaulted" {
  source = "./modules/defaulted"
}
module "fe" {
  source   = "./modules/storage"
  for_each = toset(["x", "y"])
  acl      = "public-read"
}

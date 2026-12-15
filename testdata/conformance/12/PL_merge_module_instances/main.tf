# Each instance of the module calls versions its own bucket. The plan writes
# the module's configuration once, without the keys of its instances.
module "m" {
  source   = "./mod"
  for_each = toset(["a", "b"])
  name     = each.key
}

module "m" {
  source = "./mod"
  for_each = {
    "a\"b" = 1
    "c[d]" = 2
    "e.f"  = 3
  }
  value = each.value
}

module "n" {
  source = "./mod"
  count  = 2
  value  = count.index
}

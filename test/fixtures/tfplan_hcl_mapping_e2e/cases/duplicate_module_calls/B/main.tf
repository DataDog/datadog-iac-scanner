# B root, padded so its lines differ from A

module "m" {
  source = "../mods/x"
  name   = "other-bucket"
  acl    = "public-read"
}

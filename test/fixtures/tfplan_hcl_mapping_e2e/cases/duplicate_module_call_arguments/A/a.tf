module "m" {
  source = "../mods/x"
  name   = "a-bucket"
  # dd-iac-scan ignore-line
  acl    = "private"
}

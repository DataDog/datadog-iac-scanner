# dd-iac-scan disable=review-s3_custom_text
module "m" {
  source = "../mods/x"
  name   = "a-bucket"
  # dd-iac-scan ignore-line
  acl    = "private"
}

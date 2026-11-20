resource "aws_s3_bucket" "logs" {
  bucket = "staging-logs"
  acl    = "public-read"
}

module "network" {
  source       = "../../modules/network"
  cidr         = "10.1.0.0/16"
  allowed_cidr = "10.0.0.0/8"
}

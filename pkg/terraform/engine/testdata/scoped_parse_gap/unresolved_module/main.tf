resource "aws_s3_bucket" "b" {
  bucket = "acme-b"
}

module "missing" {
  source = "./does-not-exist"
}

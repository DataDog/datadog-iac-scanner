resource "aws_s3_bucket" "b" {
  bucket = "acme-b"
}

resource "aws_s3_bucket" "c" {
  bucket = "acme-c"
}

module "missing" {
  source = "./does-not-exist"
  bucket = aws_s3_bucket.b.id
}

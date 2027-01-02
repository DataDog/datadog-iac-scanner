# A bucket read from a module output, and one read through a foreign key: the
# bucket of a logging configuration, which is the id of a bucket.
module "m" {
  source = "./mod"
}

resource "aws_s3_bucket" "b" {
  bucket = "conformance-module-output"
}

resource "aws_s3_bucket_logging" "l" {
  bucket        = aws_s3_bucket.b.id
  target_bucket = module.m.bucket
  target_prefix = "log/"
}

resource "aws_s3_bucket_versioning" "v" {
  bucket = aws_s3_bucket_logging.l.bucket
  versioning_configuration {
    status = "Enabled"
  }
}

# A data source that depends on a bucket reads the bucket its arguments name,
# after it: another one here.
resource "aws_s3_bucket" "b" {
  bucket = "conformance-6-d1"
}

data "aws_s3_bucket" "d" {
  bucket     = "conformance-6-d1-other"
  depends_on = [aws_s3_bucket.b]
}

resource "aws_s3_bucket_versioning" "v" {
  bucket = data.aws_s3_bucket.d.id
  versioning_configuration {
    status = "Enabled"
  }
}

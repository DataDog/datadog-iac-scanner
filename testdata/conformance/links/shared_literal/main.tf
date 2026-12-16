# A literal that many buckets have: their names are not names, and each may
# be the bucket the literal names. A reference to one of them reads it,
# whatever the others are.
resource "aws_s3_bucket" "b" {
  count  = 9
  bucket = "conformance-shared-literal"
}

resource "aws_s3_bucket_versioning" "v" {
  bucket = "conformance-shared-literal"
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_versioning" "r" {
  bucket = aws_s3_bucket.b[0].bucket
  versioning_configuration {
    status = "Enabled"
  }
}

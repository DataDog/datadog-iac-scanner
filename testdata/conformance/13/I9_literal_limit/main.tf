# A literal that more buckets have than a literal names: their names are not
# names, but each may still be the bucket the literal names. A reference to
# one of them reads it, whatever the others are.
resource "aws_s3_bucket" "b" {
  count  = 9
  bucket = "conformance-13-i9"
}

resource "aws_s3_bucket_versioning" "v" {
  bucket = "conformance-13-i9"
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

# Each versioning reads the id of the bucket its own count.index names. The
# plan writes the reference without the index and the id is unknown, so the
# plan alone has both buckets as candidates of each versioning.
resource "aws_s3_bucket" "logs" {
  count  = 2
  bucket = "conformance-12-logs-${count.index}"
}

resource "aws_s3_bucket_versioning" "v" {
  count  = 2
  bucket = aws_s3_bucket.logs[count.index].id
  versioning_configuration {
    status = "Enabled"
  }
}

# A bucket read from a variable may be any bucket, also beside the id of a
# bucket; one read from the id of a bucket is that bucket.
variable "bucket" {
  type = string
}

resource "aws_s3_bucket" "b" {
  bucket = "conformance-unknown-reference"
}

resource "aws_s3_bucket_versioning" "from_variable" {
  bucket = var.bucket
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_versioning" "from_id" {
  bucket = aws_s3_bucket.b.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_versioning" "either" {
  bucket = coalesce(var.bucket, aws_s3_bucket.b.id)
  versioning_configuration {
    status = "Enabled"
  }
}

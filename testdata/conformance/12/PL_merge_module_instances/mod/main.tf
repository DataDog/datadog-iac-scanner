variable "name" {}

resource "aws_s3_bucket" "this" {
  bucket = "conformance-12-module-${var.name}"
}

resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this.id
  versioning_configuration {
    status = "Enabled"
  }
}

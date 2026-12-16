# An id a function changes, or a condition on it decides, or try reads: each
# holds the id the mock draws, and none holds every id.
resource "aws_s3_bucket" "b" {
  bucket_prefix = "functions-"
}

resource "aws_s3_bucket" "other" {
  bucket_prefix = "functions-"
}

resource "aws_s3_bucket_versioning" "lower" {
  bucket = lower(aws_s3_bucket.b.id)
  versioning_configuration {
    status = "Enabled"
  }
}

resource "terraform_data" "replace" {
  input = replace(aws_s3_bucket.b.id, "-", "")
}

resource "terraform_data" "condition" {
  input = aws_s3_bucket.b.id != "b" ? aws_s3_bucket.b.id : "other"
}

resource "terraform_data" "try" {
  input = try(aws_s3_bucket.b.id, "")
}

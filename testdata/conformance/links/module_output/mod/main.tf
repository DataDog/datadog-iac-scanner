resource "aws_s3_bucket" "logs" {
  bucket = "conformance-module-output-logs"
}

output "bucket" {
  value = aws_s3_bucket.logs.id
}

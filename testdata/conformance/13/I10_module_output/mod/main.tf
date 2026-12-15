resource "aws_s3_bucket" "logs" {
  bucket = "conformance-13-i10-logs"
}

output "bucket" {
  value = aws_s3_bucket.logs.id
}

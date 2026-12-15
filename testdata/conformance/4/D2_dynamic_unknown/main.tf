variable "rules" {
  type = list(string)
}

resource "aws_s3_bucket_lifecycle_configuration" "x" {
  bucket = "conformance-4-dynamic-unknown"
  dynamic "rule" {
    for_each = var.rules
    content {
      id     = rule.value
      status = "Enabled"
      filter {
        prefix = "logs/"
      }
    }
  }
}

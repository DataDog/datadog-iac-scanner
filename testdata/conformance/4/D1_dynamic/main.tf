locals {
  rules = { logs = "logs/", tmp = "tmp/" }
}

resource "aws_s3_bucket_lifecycle_configuration" "x" {
  bucket = "conformance-4-dynamic"
  dynamic "rule" {
    for_each = local.rules
    iterator = r
    content {
      id     = r.key
      status = "Enabled"
      dynamic "filter" {
        for_each = [r.value]
        content {
          prefix = filter.value
        }
      }
    }
  }
}

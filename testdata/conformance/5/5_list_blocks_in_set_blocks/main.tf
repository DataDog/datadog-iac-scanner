# A list block (destination) in a set block (rules) in a list block.
resource "aws_s3_bucket" "x" {
  bucket = "conformance-5-in-set"

  replication_configuration {
    role = "arn:aws:iam::123456789012:role/replication"

    rules {
      id       = "a"
      priority = 1
      status   = "Enabled"
      filter {}
      destination {
        bucket = "arn:aws:s3:::conformance-5-replica-a"
      }
    }

    rules {
      id       = "b"
      priority = 2
      status   = "Enabled"
      filter {}
      destination {
        bucket = "arn:aws:s3:::conformance-5-replica-b"
      }
    }
  }
}

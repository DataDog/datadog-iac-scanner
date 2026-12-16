# The first run keeps the id the mock draws, which no function changes. The
# others give ids with upper case and a dash, and the value the condition
# tests.
mock_provider "aws" {}

run "r1" {
  command   = apply
  state_key = "r1"
}

run "r2" {
  command   = apply
  state_key = "r2"
  override_resource {
    target = aws_s3_bucket.b
    values = { id = "Functions-Bucket" }
  }
}

run "r3" {
  command   = apply
  state_key = "r3"
  override_resource {
    target = aws_s3_bucket.b
    values = { id = "b" }
  }
}

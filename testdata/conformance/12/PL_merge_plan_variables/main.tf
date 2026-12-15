# The plan is made with pick = 1 (plan.tfvars.json), which no file the
# configuration loads sets: the root is evaluated with the plan's variables,
# so bucket 1 is versioned, not bucket 0 of the default, and the input of
# terraform_data is the plan's pick.
variable "pick" {
  default = 0
}

resource "aws_s3_bucket" "b" {
  count  = 2
  bucket = "conformance-12-pick-${count.index}"
}

resource "aws_s3_bucket_versioning" "v" {
  bucket = aws_s3_bucket.b[var.pick].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "terraform_data" "pick" {
  input = var.pick
}

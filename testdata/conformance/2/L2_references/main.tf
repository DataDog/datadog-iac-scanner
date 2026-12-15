# A local reads an argument of another resource, which is known, and its id
# and output, which are known only after apply, as is the arn of a bucket.
resource "terraform_data" "a" {
  input = "seed"
}

locals {
  from_a = "${terraform_data.a.input}-x"
}

resource "terraform_data" "b" {
  input = {
    known   = local.from_a
    unknown = terraform_data.a.id
    output  = terraform_data.a.output
    arn     = aws_s3_bucket.b.arn
  }
}

resource "aws_s3_bucket" "b" {
  bucket = "conformance-2-${terraform_data.a.input}"
  tags = {
    Source = local.from_a
    Id     = terraform_data.a.id
  }
}

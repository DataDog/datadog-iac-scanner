# References to the instances of a block that read their attributes through
# the object of each, which no static read names: each Computed attribute is
# unknown in the plan, and the bodies that read one plan.
resource "aws_s3_bucket" "m" {
  for_each = toset(["conf-r1-a", "conf-r1-c"])
  bucket   = each.key
}

resource "aws_s3_bucket_versioning" "fe" {
  for_each = aws_s3_bucket.m
  bucket   = each.value.id
  versioning_configuration {
    status = "Suspended"
  }
}

resource "aws_s3_bucket_public_access_block" "f" {
  for_each          = { for k, b in aws_s3_bucket.m : k => b.id }
  bucket            = each.value
  region            = "us-east-1"
  block_public_acls = false
}

resource "aws_iam_policy" "p" {
  name = "conf-r1-p"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = [for b in aws_s3_bucket.m : "${b.arn}/*"] }]
  })
}

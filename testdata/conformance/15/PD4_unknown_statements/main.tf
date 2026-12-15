# A static statement beside a dynamic one whose for_each is unknown: the
# statements are unknown, the Deny among them.
resource "aws_s3_bucket" "b" {
  bucket = "conf-bucket"
}

data "aws_iam_policy_document" "p" {
  statement {
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = ["arn:aws:s3:::conf-bucket/*"]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
  dynamic "statement" {
    for_each = split(",", aws_s3_bucket.b.arn)
    content {
      actions = ["s3:GetObject"]
    }
  }
}

resource "aws_s3_bucket_policy" "p" {
  bucket = "conf-bucket"
  policy = data.aws_iam_policy_document.p.json
}

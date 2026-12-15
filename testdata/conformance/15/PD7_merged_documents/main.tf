# A document merges the json of another, a JSON source and an override.
data "aws_iam_policy_document" "base" {
  statement {
    sid     = "Base"
    actions = ["s3:GetObject"]
  }
  statement {
    sid     = "Replaced"
    actions = ["s3:PutObject"]
  }
}
data "aws_iam_policy_document" "p" {
  source_policy_documents = [data.aws_iam_policy_document.base.json, <<-EOT
    {"Statement": [{"Sid": "Json", "Effect": "Allow", "Action": ["s3:a", "s3:c", "s3:b"],
      "Principal": {"AWS": ["a", "c", "b", "a"], "Service": "z.amazonaws.com"},
      "Condition": {"NumericLessThan": {"aws:MultiFactorAuthAge": ["1.50", "3600"]}}}]}
    EOT
  ]
  override_policy_documents = [jsonencode({
    Statement = [{ Sid = "Replaced", Effect = "Deny", Action = "s3:DeleteObject", Resource = ["a", "c", "b"] }]
  })]
  statement {
    sid     = "Own"
    actions = ["s3:ListBucket"]
  }
}
resource "aws_iam_policy" "x" {
  name   = "conf-merged"
  policy = data.aws_iam_policy_document.p.json
}

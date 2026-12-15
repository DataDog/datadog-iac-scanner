# The provider reads a source or override document with encoding/json into
# its statement type: a key matches a field in any case, a key with no field,
# such as Actions, is dropped, a string principal is every principal, and a
# condition value not a string, a bool or a list of strings is dropped.
data "aws_iam_policy_document" "p" {
  source_policy_documents = [
    jsonencode({ Statement = [{ Sid = "N", Effect = "Allow", Action = "s3:*", Resource = "*", Condition = {
    NumericLessThan = { "aws:MultiFactorAuthAge" = 3600 }, Bool = { "aws:SecureTransport" = true } } }] }),
    jsonencode({ version = "2012-10-17", statement = [{ sid = "L", effect = "Deny", action = "s3:*", resource = "*",
    condition = { Bool = { "aws:SecureTransport" = "false" } } }] }),
    jsonencode({ Statement = [{ Sid = "M", Effect = "Allow", Actions = ["s3:*"], Resources = ["*"], Principals = { AWS = "*" } }] }),
    jsonencode({ Statement = [{ Sid = "P", Effect = "Allow", Action = "s3:GetObject", Principal = "arn:aws:iam::123456789012:root" }] }),
  ]
  override_policy_documents = [jsonencode({ Statement = [{ SID = "Own", Effect = "Deny", Action = "s3:PutObject" }] })]
  statement {
    sid     = "Own"
    actions = ["s3:GetObject"]
  }
}
resource "aws_iam_policy" "x" {
  name   = "conf-source-grammar"
  policy = data.aws_iam_policy_document.p.json
}

# Roles read directly, by a known choice, in a template and by an unknown id.
variable "first" {
  default = true
}

resource "aws_iam_role" "r" {
  for_each           = toset(["a", "b"])
  name               = "conformance-12-${each.key}"
  assume_role_policy = "{}"
}

resource "aws_iam_role_policy_attachment" "direct" {
  role       = aws_iam_role.r["a"].name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
resource "aws_iam_role_policy_attachment" "chosen" {
  role       = var.first ? aws_iam_role.r["a"].name : aws_iam_role.r["b"].name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
resource "aws_iam_role_policy_attachment" "template" {
  role       = "${aws_iam_role.r["b"].name}-x"
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
resource "aws_iam_role_policy_attachment" "unknown" {
  role       = aws_iam_role.r["b"].id
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# A role and a bucket that exist, whose ids the plan knows: the id of a role
# is its name, and the ids of a bucket and of its versioning are the bucket's
# name.
resource "aws_iam_role" "r" {
  name               = "conformance-12-role"
  assume_role_policy = "{}"
}

resource "aws_iam_role_policy_attachment" "direct" {
  role       = aws_iam_role.r.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_s3_bucket" "b" {
  bucket = "conformance-12-bucket"
}

resource "aws_s3_bucket_versioning" "v" {
  bucket = aws_s3_bucket.b.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_glue_security_configuration" "c" {
  name = "conf"
  encryption_configuration {
    cloudwatch_encryption {}
    job_bookmarks_encryption {}
    s3_encryption {}
  }
}

resource "aws_iam_policy_attachment" "a" {
  name       = "conf"
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
  roles      = ["conf"]
}

resource "aws_instance" "i" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  metadata_options {}
}

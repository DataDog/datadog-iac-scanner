resource "aws_s3_bucket_cors_configuration" "c" {
  bucket = "conf-bucket"
  cors_rule {
    allowed_methods = ["GET"]
    allowed_origins = ["*"]
  }
}

resource "aws_s3_bucket_website_configuration" "w" {
  bucket = "conf-bucket"
  index_document {
    suffix = "index.html"
  }
}

resource "aws_sagemaker_notebook_instance" "n" {
  name          = "conf"
  role_arn      = "arn:aws:iam::123456789012:role/r"
  instance_type = "ml.t3.medium"
}

resource "aws_security_group" "g" {
  egress {
    from_port = 0
    to_port   = 0
    protocol  = "-1"
  }
}

# Each resource omits Optional attributes whose planned value facts.json gives.

resource "aws_eks_cluster" "c" {
  name     = "conf"
  role_arn = "arn:aws:iam::123456789012:role/conf"
  vpc_config {
    subnet_ids = ["subnet-1", "subnet-2"]
  }
}

resource "aws_guardduty_detector" "d" {}

resource "aws_iam_account_password_policy" "p" {}

resource "aws_iam_user_login_profile" "p" {
  user = "conf"
}

resource "aws_kinesis_stream" "s" {
  name        = "conf"
  shard_count = 1
}

resource "aws_kms_key" "k" {}

resource "aws_lambda_permission" "p" {
  action        = "lambda:InvokeFunction"
  function_name = "conf"
  principal     = "s3.amazonaws.com"
}

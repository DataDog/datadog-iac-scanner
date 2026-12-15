# Each resource omits Optional attributes whose planned value facts.json gives.

resource "aws_cloudtrail" "t" {
  name           = "conf"
  s3_bucket_name = "conf"
}

resource "aws_cloudwatch_log_group" "g" {}

resource "aws_cognito_user_pool" "p" {
  name = "conf"
}

resource "aws_db_instance" "omitted" {
  instance_class    = "db.t3.micro"
  allocated_storage = 20
}

resource "aws_docdb_cluster" "c" {}

resource "aws_ebs_encryption_by_default" "e" {}

resource "aws_ecr_repository" "r" {
  name = "conf"
}

# Each resource omits Optional attributes whose planned value facts.json gives.

resource "aws_neptune_cluster_instance" "i" {
  cluster_identifier = "conf"
  instance_class     = "db.t3.medium"
}

resource "aws_organizations_organization" "o" {}

resource "aws_rds_cluster" "c" {
  engine = "aurora-mysql"
}

resource "aws_route53_record" "r" {
  name    = "conf.example.com"
  type    = "A"
  zone_id = "Z123"
  alias {
    name                   = "conf.example.com"
    zone_id                = "Z123"
    evaluate_target_health = false
  }
}

resource "aws_s3_bucket_public_access_block" "b" {
  bucket = "conf"
}

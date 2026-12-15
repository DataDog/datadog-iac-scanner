# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_config_configuration_aggregator" "organization" {
  name = "conf-organization"
  organization_aggregation_source {
    role_arn = "arn:aws:iam::123456789012:role/conf"
    regions  = ["us-east-1"]
  }
}

resource "aws_dax_cluster" "c" {
  cluster_name       = "conf"
  iam_role_arn       = "arn:aws:iam::123456789012:role/conf"
  node_type          = "dax.t3.small"
  replication_factor = 1
  server_side_encryption {}
}

resource "aws_db_snapshot" "s" {
  db_instance_identifier = "conf"
  db_snapshot_identifier = "conf"
}

resource "aws_db_snapshot_copy" "c" {
  source_db_snapshot_identifier = "conf"
  target_db_snapshot_identifier = "conf-copy"
}

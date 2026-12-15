# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_security_group_rule" "r" {
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  security_group_id = "sg-12345678"
  cidr_blocks       = ["10.0.0.0/8"]
}

resource "aws_workspaces_workspace" "w" {
  bundle_id    = "wsb-12345678"
  directory_id = "d-12345678"
  user_name    = "conf"
  workspace_properties {}
}

resource "aws_elasticache_replication_group" "g" {
  replication_group_id = "conf"
  description          = "conf"
  node_type            = "cache.t3.micro"
}

resource "aws_sqs_queue" "q" {}

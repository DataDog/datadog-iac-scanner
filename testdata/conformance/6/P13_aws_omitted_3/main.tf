resource "aws_dynamodb_table" "t" {
  name         = "conf"
  hash_key     = "id"
  billing_mode = "PAY_PER_REQUEST"
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_ecr_repository" "r" {
  name = "conf"
  encryption_configuration {}
}

resource "aws_elasticache_cluster" "c" {
  cluster_id      = "conf"
  engine          = "redis"
  node_type       = "cache.t3.micro"
  num_cache_nodes = 1
}

resource "aws_elasticache_replication_group" "g" {
  replication_group_id = "conf"
  description          = "conf"
  node_type            = "cache.t3.micro"
}

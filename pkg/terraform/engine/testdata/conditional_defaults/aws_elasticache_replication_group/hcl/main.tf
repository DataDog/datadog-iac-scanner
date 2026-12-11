resource "aws_elasticache_replication_group" "omitted" {
  replication_group_id = "rg-omitted"
  description          = "engine omitted: redis"
  node_type            = "cache.t3.micro"
}

resource "aws_elasticache_replication_group" "redis" {
  replication_group_id = "rg-redis"
  description          = "redis"
  node_type            = "cache.t3.micro"
  engine               = "redis"
}

resource "aws_elasticache_replication_group" "valkey" {
  replication_group_id = "rg-valkey"
  description          = "valkey"
  node_type            = "cache.t3.micro"
  engine               = "valkey"
}

resource "aws_elasticache_replication_group" "written" {
  replication_group_id       = "rg-written"
  description                = "written"
  node_type                  = "cache.t3.micro"
  engine                     = "valkey"
  at_rest_encryption_enabled = false
}

resource "aws_elasticache_global_replication_group" "global" {
  global_replication_group_id_suffix = "global"
  primary_replication_group_id       = aws_elasticache_replication_group.redis.id
}

resource "aws_elasticache_replication_group" "member" {
  replication_group_id        = "rg-member"
  description                 = "a member takes the global datastore's engine"
  global_replication_group_id = aws_elasticache_global_replication_group.global.global_replication_group_id
}

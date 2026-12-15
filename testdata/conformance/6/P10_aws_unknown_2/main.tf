# Each resource omits Optional and Computed attributes its provider plans unknown.

resource "aws_ecs_service" "s" {
  name = "conf"
}

resource "aws_ecs_task_definition" "t" {
  family                = "conf"
  container_definitions = jsonencode([{ name = "conf", image = "conf", essential = true }])
}

resource "aws_efs_file_system" "f" {}

resource "aws_elasticache_cluster" "omitted" {
  cluster_id           = "conf-omitted"
  replication_group_id = "conf"
}

resource "aws_elasticache_cluster" "redis" {
  cluster_id = "conf-redis"
  node_type  = "cache.t3.micro"
  engine     = "redis"
}

resource "aws_elasticache_cluster" "memcached" {
  cluster_id = "conf-memcached"
  node_type  = "cache.t3.micro"
  engine     = "memcached"
}

# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "alicloud_actiontrail_trail" "t" {
  trail_name = "conf"
}

resource "alicloud_cs_kubernetes" "k" {
  master_instance_types = ["ecs.g6.large", "ecs.g6.large", "ecs.g6.large"]
  master_vswitch_ids    = ["vsw-1", "vsw-2", "vsw-3"]
  addons {
    config = "{}"
  }
}

resource "alicloud_cs_kubernetes_node_pool" "p" {
  cluster_id     = "conf"
  node_pool_name = "conf"
  vswitch_ids    = ["vsw-1"]
  instance_types = ["ecs.g6.large"]
  management {}
}

resource "alicloud_db_instance" "d" {
  engine           = "MySQL"
  engine_version   = "8.0"
  instance_type    = "rds.mysql.s1.small"
  instance_storage = 20
}

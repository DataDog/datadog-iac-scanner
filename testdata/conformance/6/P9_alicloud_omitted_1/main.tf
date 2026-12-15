# Each resource omits Optional attributes whose planned value facts.json gives.

resource "alicloud_actiontrail_trail" "t" {
  trail_name = "conf"
}

resource "alicloud_cs_kubernetes" "k" {
  master_instance_types = ["ecs.g6.large", "ecs.g6.large", "ecs.g6.large"]
  master_vswitch_ids    = ["vsw-1", "vsw-2", "vsw-3"]
}

resource "alicloud_db_instance" "d" {
  engine           = "MySQL"
  engine_version   = "8.0"
  instance_type    = "rds.mysql.s1.small"
  instance_storage = 20
}

resource "alicloud_kms_key" "k" {}

resource "alicloud_log_audit" "a" {
  display_name = "conf"
  aliuid       = "123456789"
}

resource "alicloud_log_store" "s" {
  project_name  = "conf"
  logstore_name = "conf"
}

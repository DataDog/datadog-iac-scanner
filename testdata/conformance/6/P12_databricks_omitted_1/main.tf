# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "databricks_cluster" "c" {
  spark_version = "15.4.x-scala2.12"
  node_type_id  = "conf"
  autoscale {}
  aws_attributes {}
}

resource "databricks_cluster" "azure" {
  spark_version = "15.4.x-scala2.12"
  node_type_id  = "conf"
  num_workers   = 1
  azure_attributes {}
}

resource "databricks_cluster" "gcp" {
  spark_version = "15.4.x-scala2.12"
  node_type_id  = "conf"
  num_workers   = 1
  gcp_attributes {}
}

resource "databricks_permissions" "p" {
  cluster_id = "conf"
  access_control {
    user_name = "conf@example.com"
  }
}

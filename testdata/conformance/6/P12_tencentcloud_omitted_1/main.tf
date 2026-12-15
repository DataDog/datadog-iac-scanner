# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "tencentcloud_cbs_storage" "s" {
  availability_zone = "ap-guangzhou-3"
  storage_name      = "conf"
  storage_size      = 50
  storage_type      = "CLOUD_PREMIUM"
}

resource "tencentcloud_kubernetes_cluster" "c" {
  vpc_id = "vpc-conf"
  master_config {
    instance_type = "S5.MEDIUM4"
    subnet_id     = "subnet-conf"
  }
  worker_config {
    instance_type = "S5.MEDIUM4"
    subnet_id     = "subnet-conf"
  }
}

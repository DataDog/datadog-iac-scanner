# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "alicloud_launch_template" "t" {
  data_disks {
    size = 20
  }
}

resource "alicloud_oss_bucket" "b" {
  server_side_encryption_rule {
    sse_algorithm = "KMS"
  }
}

resource "alicloud_security_group_rule" "r" {
  type              = "ingress"
  ip_protocol       = "all"
  security_group_id = "sg-1"
  cidr_ip           = "10.0.0.0/8"
}

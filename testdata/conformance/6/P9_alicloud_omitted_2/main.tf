# Each resource omits Optional attributes whose planned value facts.json gives.

resource "alicloud_oss_bucket" "b" {}

resource "alicloud_ram_account_password_policy" "p" {}

resource "alicloud_ros_stack" "s" {
  stack_name = "conf"
}

resource "alicloud_ros_stack_instance" "i" {
  stack_group_name          = "conf"
  stack_instance_account_id = "123456789"
  stack_instance_region_id  = "cn-hangzhou"
}

resource "alicloud_security_group_rule" "r" {
  type                     = "ingress"
  ip_protocol              = "tcp"
  security_group_id        = "sg-1"
  source_security_group_id = "sg-2"
  port_range               = "443/443"
}

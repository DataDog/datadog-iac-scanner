resource "tencentcloud_security_group_rule_set" "s" {
  security_group_id = "sg-12345678"
  ingress {
    action = "ACCEPT"
  }
}

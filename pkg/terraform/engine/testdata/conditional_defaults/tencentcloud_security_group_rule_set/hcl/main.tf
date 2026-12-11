resource "tencentcloud_security_group_rule_set" "rules" {
  security_group_id = "sg-12345678"

  ingress {
    action     = "ACCEPT"
    cidr_block = "0.0.0.0/0"
  }

  ingress {
    action     = "ACCEPT"
    cidr_block = "10.0.0.0/16"
    protocol   = "TCP"
  }

  ingress {
    action              = "ACCEPT"
    cidr_block          = "10.0.0.0/16"
    service_template_id = "ppm-12345678"
  }

  ingress {
    action                 = "ACCEPT"
    cidr_block             = "10.0.0.0/16"
    service_template_group = "ppmg-12345678"
  }

  ingress {
    action     = "DROP"
    cidr_block = "10.1.0.0/16"
    protocol   = "UDP"
    port       = "53"
  }
}

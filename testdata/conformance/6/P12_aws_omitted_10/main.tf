# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_elb" "e" {
  availability_zones = ["us-east-1a"]
  access_logs {
    bucket = "conf"
  }
  listener {
    instance_port     = 80
    instance_protocol = "http"
    lb_port           = 80
    lb_protocol       = "http"
  }
}

resource "aws_globalaccelerator_accelerator" "a" {
  name = "conf"
  attributes {}
}

resource "aws_glue_data_catalog_encryption_settings" "s" {
  data_catalog_encryption_settings {
    connection_password_encryption {
      return_connection_password_encrypted = true
    }
    encryption_at_rest {
      catalog_encryption_mode = "SSE-KMS"
    }
  }
}

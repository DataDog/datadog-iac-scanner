resource "aws_db_instance" "d" {
  instance_class    = "db.t3.micro"
  engine            = "mysql"
  allocated_storage = 10
  username          = "admin"
  password          = "fakepassword"
}

resource "aws_default_network_acl" "a" {
  default_network_acl_id = "acl-12345678"
  ingress {
    protocol  = "-1"
    rule_no   = 100
    action    = "allow"
    from_port = 0
    to_port   = 0
  }
}

resource "aws_dms_endpoint" "e" {
  endpoint_id   = "conf"
  endpoint_type = "target"
  engine_name   = "kafka"
  kafka_settings {
    broker = "b.example.com:9092"
  }
}

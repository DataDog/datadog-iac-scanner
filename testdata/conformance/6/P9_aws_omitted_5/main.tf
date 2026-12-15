# Each resource omits Optional attributes whose planned value facts.json gives.

resource "aws_launch_configuration" "c" {
  image_id      = "ami-12345678"
  instance_type = "t3.micro"
}

resource "aws_load_balancer_policy" "p" {
  load_balancer_name = "conf"
  policy_name        = "conf"
  policy_type_name   = "SSLNegotiationPolicyType"
  policy_attribute {
    value = "true"
  }
}

resource "aws_mq_broker" "b" {
  broker_name        = "conf"
  engine_type        = "ActiveMQ"
  engine_version     = "5.18"
  host_instance_type = "mq.t3.micro"
  user {
    username = "conf"
    password = "conf-password-0"
  }
}

resource "aws_neptune_cluster" "c" {}

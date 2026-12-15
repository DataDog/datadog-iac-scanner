resource "aws_mq_broker" "b" {
  broker_name        = "conf"
  engine_type        = "ActiveMQ"
  engine_version     = "5.18"
  host_instance_type = "mq.t3.micro"
  user {
    username = "admin"
    password = "fakepassword1"
  }
  logs {}
}

resource "aws_msk_cluster" "k" {
  cluster_name           = "conf"
  kafka_version          = "3.6.0"
  number_of_broker_nodes = 3
  broker_node_group_info {
    client_subnets  = ["subnet-1", "subnet-2", "subnet-3"]
    instance_type   = "kafka.t3.small"
    security_groups = ["sg-1"]
  }
  encryption_info {
    encryption_in_transit {}
  }
}

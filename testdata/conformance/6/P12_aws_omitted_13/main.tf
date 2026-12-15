# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_load_balancer_policy" "p" {
  load_balancer_name = "conf"
  policy_name        = "conf"
  policy_type_name   = "SSLNegotiationPolicyType"
  policy_attribute {
    name = "Reference-Security-Policy"
  }
}

resource "aws_msk_cluster" "c" {
  cluster_name           = "conf"
  kafka_version          = "3.6.0"
  number_of_broker_nodes = 2
  broker_node_group_info {
    client_subnets  = ["subnet-1", "subnet-2"]
    instance_type   = "kafka.t3.small"
    security_groups = ["sg-12345678"]
    connectivity_info {
      public_access {}
    }
  }
}

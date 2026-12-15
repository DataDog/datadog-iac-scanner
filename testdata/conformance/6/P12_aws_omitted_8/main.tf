# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_eks_cluster" "c" {
  name     = "conf"
  role_arn = "arn:aws:iam::123456789012:role/conf"
  vpc_config {
    subnet_ids = ["subnet-1", "subnet-2"]
  }
}

resource "aws_eks_node_group" "g" {
  cluster_name  = "conf"
  node_role_arn = "arn:aws:iam::123456789012:role/conf"
  subnet_ids    = ["subnet-1"]
  scaling_config {
    desired_size = 1
    max_size     = 1
    min_size     = 1
  }
  remote_access {}
}

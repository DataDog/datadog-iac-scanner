# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_default_security_group" "omitted" {
  vpc_id = "vpc-12345678"
}

resource "aws_default_security_group" "blocks" {
  vpc_id = "vpc-87654321"
  ingress {
    from_port = 443
    to_port   = 443
    protocol  = "tcp"
  }
  egress {
    from_port = 0
    to_port   = 0
    protocol  = "-1"
  }
}

resource "aws_ecs_task_definition" "t" {
  family                = "conf"
  container_definitions = jsonencode([{ name = "conf", image = "conf", essential = true }])
  volume {
    name = "conf"
    efs_volume_configuration {
      file_system_id = "fs-12345678"
    }
  }
}

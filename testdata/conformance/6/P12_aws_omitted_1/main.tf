# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_acm_certificate" "imported" {
  domain_name       = "conf.example.com"
  validation_method = "DNS"
}

resource "aws_alb" "a" {
  subnets = ["subnet-1", "subnet-2"]
}

resource "aws_alb" "network" {
  load_balancer_type = "network"
  subnets            = ["subnet-1", "subnet-2"]
}

resource "aws_alb_listener" "l" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/conf/1"
  default_action {
    type = "redirect"
    redirect {
      status_code = "HTTP_301"
    }
  }
}

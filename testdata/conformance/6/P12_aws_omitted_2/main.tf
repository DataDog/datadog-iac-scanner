# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_lb_listener" "redirect" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/conf/1"
  default_action {
    type = "redirect"
    redirect {
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb" "l" {
  subnets = ["subnet-1", "subnet-2"]
}

resource "aws_ami" "a" {
  name = "conf"
  ebs_block_device {
    device_name = "/dev/sdb"
  }
}

resource "aws_api_gateway_domain_name" "d" {
  domain_name     = "api.conf.example.com"
  certificate_arn = "arn:aws:acm:us-east-1:123456789012:certificate/conf"
}

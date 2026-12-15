# Each resource omits Optional and Computed attributes its provider plans unknown.

resource "aws_acm_certificate" "c" {
  domain_name       = "conf.example.com"
  validation_method = "DNS"
}

resource "aws_api_gateway_domain_name" "d" {
  domain_name     = "api.conf.example.com"
  certificate_arn = "arn:aws:acm:us-east-1:123456789012:certificate/conf"
}

resource "aws_cloudformation_stack" "url" {
  name         = "conf-url"
  template_url = "https://conf.s3.amazonaws.com/template.json"
}

resource "aws_dms_endpoint" "e" {
  endpoint_id   = "conf"
  endpoint_type = "source"
  engine_name   = "mysql"
}

resource "aws_dms_replication_instance" "r" {
  replication_instance_class = "dms.t3.micro"
  replication_instance_id    = "conf"
}

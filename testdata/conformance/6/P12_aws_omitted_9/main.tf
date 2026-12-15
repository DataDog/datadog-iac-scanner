# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_elasticsearch_domain" "d" {
  domain_name = "conf"
  advanced_security_options {
    enabled = true
  }
  domain_endpoint_options {}
  encrypt_at_rest {
    enabled = true
  }
  log_publishing_options {
    cloudwatch_log_group_arn = "arn:aws:logs:us-east-1:123456789012:log-group:conf"
    log_type                 = "INDEX_SLOW_LOGS"
  }
  vpc_options {
    subnet_ids = ["subnet-1"]
  }
}

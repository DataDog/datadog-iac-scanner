resource "aws_cloudwatch_log_metric_filter" "f" {
  name           = "conf-c4"
  log_group_name = "conf-trail"
  pattern        = "{ $.eventName = CreateCustomerGateway }"
  metric_transformation {
    name      = "Gateways"
    namespace = "CIS"
    value     = "1"
  }
}
resource "aws_cloudwatch_metric_alarm" "other_region" {
  region              = "eu-west-1"
  alarm_name          = "conf-c4-region"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Gateways"
  namespace           = "CIS"
  statistic           = "Sum"
  threshold           = 1
}
resource "aws_cloudwatch_metric_alarm" "other_provider" {
  provider            = aws.eu
  alarm_name          = "conf-c4-provider"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Gateways"
  namespace           = "CIS"
  statistic           = "Sum"
  threshold           = 1
}

resource "aws_cloudwatch_log_metric_filter" "f" {
  name           = "conf-c3"
  log_group_name = "conf-trail"
  pattern        = "{ $.eventName = CreateCustomerGateway }"
  metric_transformation {
    name      = "Gateways"
    namespace = "CIS"
    value     = "1"
  }
}
resource "aws_cloudwatch_metric_alarm" "unread" {
  alarm_name          = "conf-c3-unread"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  threshold           = 1
  metric_query {
    id          = "m1"
    return_data = false
    metric {
      metric_name = "Gateways"
      namespace   = "CIS"
      period      = 300
      stat        = "Sum"
    }
  }
  metric_query {
    id         = "e1"
    expression = "TIME_SERIES(1)"
  }
}
